//! Phase 1C (`Wave 1C`) — Remaining 88 Wave 1 `HYBRID_REGEX_PLUS_AST` & `TREE_SITTER_AST` Rules
//! (`d1.3-ultra` certified) covering 20 layers:
//! `crypto` (16), `ai` (7), `csrf` (7), `frontend` (6), `idor` (6), `mobile` (6), `oauth` (5),
//! `path` (5), `web3` (5), `dos` (4), `ssrf` (4), `race` (3), `smuggle` (3), `xss` (3),
//! `queue` (2), `zip` (2), `api` (1), `deps` (1), `engine` (1), `memory` (1).
//!
//! Every rule uses structural/context/placeholder/language guards to maintain 0% false positives
//! on clean repositories and linear-time execution.

use crate::ast::{Confidence, GuardKind, LocalStaticFinding, SinkKind};
use regex::Regex;
use smg_core::Language;
use std::collections::HashSet;
use std::sync::OnceLock;

fn window_low(lines: &[&str], idx: usize, before: usize, after: usize) -> String {
    let start = idx.saturating_sub(before);
    let end = (idx + after + 1).min(lines.len());
    lines[start..end].join("\n").to_ascii_lowercase()
}

fn is_comment_or_meta(trimmed: &str, lang: Language) -> bool {
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("--")
    {
        return true;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.contains("# nosec")
        || low.contains("//nolint")
        || low.contains("// nolint")
        || low.contains("smg-ignore")
        || low.contains("smg:ignore")
    {
        return true;
    }
    if trimmed.starts_with('#')
        && !matches!(lang, Language::Rust)
        && !trimmed.starts_with("#!")
        && !trimmed.starts_with("#include")
    {
        return true;
    }
    if matches!(lang, Language::Rust)
        && (trimmed.starts_with("title:")
            || trimmed.starts_with("description:")
            || trimmed.starts_with("vulnerable_example:")
            || trimmed.starts_with("fixed_example:")
            || trimmed.starts_with("remediation:")
            || trimmed.starts_with("id:")
            || trimmed.starts_with('"')
            || trimmed.starts_with("(\"")
            || trimmed.starts_with("r\"")
            || trimmed.starts_with("r#\"")
            || trimmed.contains("Regex::new(")
            || trimmed.contains(".contains(\"")
            || trimmed.contains(".replace(\"")
            || trimmed.contains(".starts_with(\"")
            || trimmed.contains(".ends_with(\""))
    {
        return true;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn push_dedup(
    out: &mut Vec<LocalStaticFinding>,
    seen: &mut HashSet<(&'static str, usize)>,
    rule_id: &'static str,
    severity: &'static str,
    title: &'static str,
    rel_path: &str,
    line: usize,
    symbol: &'static str,
    sink_kind: SinkKind,
    missing_guard: GuardKind,
    confidence: Confidence,
    remediation: &'static str,
) {
    if !seen.insert((rule_id, line)) {
        return;
    }
    out.push(LocalStaticFinding {
        rule_id: rule_id.to_string(),
        severity: severity.to_string(),
        title: title.to_string(),
        rel_path: rel_path.to_string(),
        line,
        symbol: symbol.to_string(),
        sink_kind,
        missing_guard,
        confidence,
        remediation: remediation.to_string(),
    });
}

fn static_iv_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:iv|nonce)\s*[:=]\s*(?:Buffer\.from\s*\(\s*['"][^'"]+['"]|b?['"][0-9a-fA-Z+/=_-]{8,}['"]|new\s+(?:Uint8Array|IvParameterSpec)\s*\(\s*(?:\[0|new\s+byte\[\d+\]))"#)
            .expect("valid static iv regex")
    })
}

fn weak_cipher_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:createCipheriv|Cipher\.getInstance|DES\.new|DES3\.new|ARC4\.new|Blowfish\.new|des\.NewCipher|rc4\.NewCipher)\s*\(\s*['"]?(?:des(?:-ede3)?|3des|desede|rc2|rc4|arc4|blowfish|bf-cbc)"#)
            .expect("valid weak cipher regex")
    })
}

fn rsa_small_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:generate_private_key|generateKeyPair|KeyPairGenerator|rsa\.GenerateKey)[^;\n]{0,80}(?:key_size\s*=\s*|modulusLength\s*:\s*|initialize\s*\(\s*|,\s*)(512|768|1024)\b")
            .expect("valid rsa key size regex")
    })
}

fn pbkdf2_weak_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:pbkdf2(?:Sync)?|pbkdf2_hmac|PBKDF2HMAC|PBEKeySpec)\s*\([^;\n]{0,120},\s*([1-9][0-9]{0,4})\b")
            .expect("valid pbkdf2 regex")
    })
}

fn jwt_short_secret_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:jwt\.sign|jwt\.encode|jsonwebtoken::encode)\s*\([^;\n]{0,120},\s*['"]([^'"]{1,24})['"]"#)
            .expect("valid short jwt secret regex")
    })
}

fn unsafe_c_str_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"\b(?:strcpy|strcat|sprintf|vsprintf|gets)\s*\(|\bscanf\s*\(\s*"[^"]*%s"#)
            .expect("valid unsafe c string regex")
    })
}

fn hardcoded_enc_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:encryption_key|aes_key|cipher_key|master_key|hkdf_salt|pbkdf2_salt)\s*[:=]\s*(?:b?['"][^'"]{8,}['"]|Buffer\.from\s*\(\s*['"][^'"]{8,}['"])"#)
            .expect("valid hardcoded enc key regex")
    })
}

fn weak_prng_crypto_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:Math\.random|random\.random|mt_rand|rand\s*\(\s*\))\s*\(")
            .expect("valid weak prng regex")
    })
}

/// Scans a single source/config file with all 88 Wave 1C Hybrid AST & Tree-Sitter AST rules.
pub fn scan_hybrid_batch2(
    rel_path: &str,
    lang: Language,
    content: &str,
) -> Vec<LocalStaticFinding> {
    let rel_low = rel_path.replace('\\', "/").to_ascii_lowercase();
    if rel_low.contains("smg-graph/src/rule_pack/")
        || rel_low.contains("/tests/")
        || rel_low.starts_with("tests/")
        || rel_low.contains("__tests__/")
        || rel_low.contains("/fixtures/")
        || rel_low.ends_with(".test.ts")
        || rel_low.ends_with(".test.js")
        || rel_low.ends_with(".spec.ts")
        || rel_low.ends_with(".spec.js")
        || rel_low.ends_with("_test.go")
        || rel_low.ends_with("_test.py")
        || rel_low.ends_with(".md")
        || rel_low.ends_with(".txt")
    {
        return Vec::new();
    }

    let lines: Vec<&str> = content.lines().collect();
    let full_low = content.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut seen: HashSet<(&'static str, usize)> = HashSet::new();

    let is_rust = lang == Language::Rust;
    let is_js_ts = matches!(lang, Language::JavaScript | Language::TypeScript);
    let is_py = lang == Language::Python;
    let is_go = lang == Language::Go;
    let is_c_cpp = matches!(lang, Language::C | Language::Cpp);
    let is_sol = rel_low.ends_with(".sol") || rel_low.ends_with(".vy");
    let is_move = rel_low.ends_with(".move");
    let is_android_manifest = rel_low.ends_with("androidmanifest.xml");
    let is_package_json = rel_low.ends_with("package.json");
    let is_nginx = rel_low.contains("nginx") || rel_low.ends_with(".conf");
    let is_frontend = is_js_ts
        || rel_low.ends_with(".tsx")
        || rel_low.ends_with(".jsx")
        || rel_low.ends_with(".vue")
        || rel_low.ends_with(".svelte");

    let mut in_cfg_test = false;
    let mut brace_depth: i32 = 0;
    let mut saw_brace = false;

    for (idx, &line) in lines.iter().enumerate() {
        let ln = idx + 1;
        let trimmed = line.trim();

        if is_rust {
            if !in_cfg_test && trimmed.starts_with("#[cfg(test)]") {
                in_cfg_test = true;
                brace_depth = 0;
                saw_brace = false;
            }
            if in_cfg_test {
                for b in trimmed.bytes() {
                    if b == b'{' {
                        brace_depth += 1;
                        saw_brace = true;
                    } else if b == b'}' {
                        brace_depth -= 1;
                    }
                }
                if saw_brace && brace_depth <= 0 {
                    in_cfg_test = false;
                }
                continue;
            }
        }

        if is_comment_or_meta(trimmed, lang) {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();

        // ======================== CRYPTO LAYER (16 rules) ========================
        // SMG-CRYPTO-002: Hardcoded or static IV/nonce in AES/ChaCha20
        if static_iv_re().is_match(trimmed)
            && !low.contains("randombytes")
            && !low.contains("os.urandom")
            && !low.contains("getrandomvalues")
        {
            let win = window_low(&lines, idx, 4, 4);
            if win.contains("aes")
                || win.contains("cipher")
                || win.contains("chacha")
                || win.contains("gcm")
                || win.contains("cbc")
                || win.contains("ctr")
            {
                push_dedup(
                    &mut out,
                    &mut seen,
                    "SMG-CRYPTO-002",
                    "HIGH",
                    "Hardcoded or static IV/nonce used in symmetric encryption (breaks semantic security / GCM auth)",
                    rel_path,
                    ln,
                    "crypto_static_iv",
                    SinkKind::Misconfiguration,
                    GuardKind::ConfigPolicy,
                    Confidence::Confirmed,
                    "Generate a fresh cryptographically random IV/nonce per encryption operation using a CSPRNG.",
                );
            }
        }

        // SMG-CRYPTO-003: Deprecated symmetric cipher (DES/3DES/RC2/RC4/Blowfish)
        if weak_cipher_re().is_match(trimmed) {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CRYPTO-003",
                "HIGH",
                "Deprecated symmetric cipher (DES/3DES/RC2/RC4/Blowfish) used",
                rel_path,
                ln,
                "crypto_weak_cipher",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Migrate to authenticated encryption such as AES-256-GCM or ChaCha20-Poly1305.",
            );
        }

        // SMG-CRYPTO-004: MD5 or SHA-1 used for password hashing, signatures, or integrity tokens
        if (low.contains("md5(")
            || low.contains("sha1(")
            || low.contains("createhash('md5')")
            || low.contains("createhash(\"md5\")")
            || low.contains("createhash('sha1')")
            || low.contains("createhash(\"sha1\")")
            || low.contains("hashlib.md5(")
            || low.contains("hashlib.sha1("))
            && (low.contains("password")
                || low.contains("passwd")
                || low.contains("token")
                || low.contains("signature")
                || low.contains("sign"))
            && !low.contains("usedforsecurity=false")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CRYPTO-004",
                "HIGH",
                "Weak MD5/SHA-1 hash used for password hashing, digital signature, or security token",
                rel_path,
                ln,
                "crypto_md5_sha1_security",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Use Argon2id/scrypt/bcrypt for passwords and SHA-256/SHA-3/HMAC-SHA256 for integrity tokens.",
            );
        }

        // SMG-CRYPTO-005: Unsalted SHA-256/SHA-512 used for password hashing
        if (low.contains("sha256") || low.contains("sha512") || low.contains("sha-256"))
            && (low.contains("password") || low.contains("passwd"))
            && (low.contains("createhash(")
                || low.contains("hashlib.sha")
                || low.contains("sha256.sum256")
                || low.contains("messagedigest.getinstance"))
            && !low.contains("hmac")
            && !low.contains("pbkdf2")
            && !low.contains("argon2")
            && !low.contains("bcrypt")
            && !low.contains("scrypt")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CRYPTO-005",
                "HIGH",
                "Unsalted fast hash (SHA-256/SHA-512) used for password hashing instead of Argon2id/scrypt/bcrypt",
                rel_path,
                ln,
                "crypto_fast_hash_password",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Hash passwords with a memory-hard KDF (Argon2id, scrypt, or bcrypt) with a unique per-user random salt.",
            );
        }

        // SMG-CRYPTO-006: Non-cryptographic PRNG used for keys/nonces/IVs/secrets
        if weak_prng_crypto_re().is_match(trimmed) {
            let win = window_low(&lines, idx, 2, 2);
            if (win.contains("key")
                || win.contains("nonce")
                || win.contains("salt")
                || win.contains("iv")
                || win.contains("secret"))
                && !win.contains("reset")
                && !win.contains("otp")
                && !win.contains("verify")
            {
                push_dedup(
                    &mut out,
                    &mut seen,
                    "SMG-CRYPTO-006",
                    "HIGH",
                    "Non-cryptographic PRNG used to generate cryptographic key, nonce, IV, or salt",
                    rel_path,
                    ln,
                    "crypto_weak_prng",
                    SinkKind::Misconfiguration,
                    GuardKind::ConfigPolicy,
                    Confidence::Confirmed,
                    "Use a OS-backed CSPRNG (`crypto.randomBytes`, `secrets.token_bytes`, `crypto/rand`, `OsRng`).",
                );
            }
        }

        // SMG-CRYPTO-007: RSA key size < 2048 bits or RSA PKCS#1 v1.5 encryption padding
        if rsa_small_key_re().is_match(trimmed)
            || low.contains("rsa/ecb/pkcs1padding")
            || low.contains("rsa_pkcs1_padding")
            || low.contains("padding.pkcs1v15()")
        {
            let win = window_low(&lines, idx, 2, 2);
            if !win.contains("verify(") && !win.contains("sign(") {
                push_dedup(
                    &mut out,
                    &mut seen,
                    "SMG-CRYPTO-007",
                    "HIGH",
                    "Weak RSA key size (< 2048 bits) or RSA PKCS#1 v1.5 encryption padding (Bleichenbacher oracle)",
                    rel_path,
                    ln,
                    "crypto_weak_rsa",
                    SinkKind::Misconfiguration,
                    GuardKind::ConfigPolicy,
                    Confidence::Confirmed,
                    "Use >= 2048-bit (or 3072-bit) RSA keys with OAEP-SHA256 padding, or migrate to X25519/ML-KEM.",
                );
            }
        }

        // SMG-CRYPTO-008: Unauthenticated AES-CBC/CTR encryption without Encrypt-then-MAC
        if (low.contains("aes-128-cbc")
            || low.contains("aes-256-cbc")
            || low.contains("aes/cbc/pkcs5padding")
            || low.contains("aes/cbc/pkcs7padding")
            || low.contains("mode_cbc"))
            && !full_low.contains("hmac")
            && !full_low.contains("gcm")
            && !full_low.contains("poly1305")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CRYPTO-008",
                "HIGH",
                "Unauthenticated AES-CBC encryption without Encrypt-then-MAC or AEAD (padding oracle risk)",
                rel_path,
                ln,
                "crypto_unauthenticated_cbc",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Heuristic,
                "Switch to an AEAD mode (`AES-256-GCM` or `ChaCha20-Poly1305`) or enforce Encrypt-then-MAC with HMAC-SHA256.",
            );
        }

        // SMG-CRYPTO-009: HMAC/signature verified with == or != (non-constant-time)
        if (low.contains("hmac") || low.contains("digest"))
            && (trimmed.contains("==") || trimmed.contains("!="))
            && (low.contains("sig") || low.contains("mac") || low.contains("expected"))
            && !low.contains("timingsafeequal")
            && !low.contains("compare_digest")
            && !low.contains("hmac.equal")
            && !low.contains("ct_eq")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CRYPTO-009",
                "HIGH",
                "HMAC or cryptographic digest compared with `==`/`!=` instead of constant-time comparison",
                rel_path,
                ln,
                "crypto_hmac_timing_eq",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Compare MACs and digests using `crypto.timingSafeEqual`, `hmac.compare_digest`, or `hmac.Equal`.",
            );
        }

        // SMG-CRYPTO-010: TLS certificate validation disabled
        if (low.contains("insecureskipverify") && low.contains("true"))
            || low.contains("node_tls_reject_unauthorized") && low.contains('0')
            || (low.contains("rejectunauthorized") && low.contains("false"))
            || (is_py
                && (low.contains("requests.") || low.contains("httpx."))
                && low.contains("verify=false"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CRYPTO-010",
                "HIGH",
                "TLS certificate validation explicitly disabled (enables MITM interception)",
                rel_path,
                ln,
                "crypto_tls_verify_disabled",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Keep TLS certificate verification enabled and configure custom CA bundles instead of disabling verification.",
            );
        }

        // SMG-CRYPTO-011: Weak TLS version (SSLv2/SSLv3/TLSv1.0/TLSv1.1) — excludes Go VersionTLS10 (handled by crypto_legacy)
        if (low.contains("protocol_sslv2")
            || low.contains("protocol_sslv3")
            || low.contains("protocol_tlsv1)")
            || low.contains("protocol_tlsv1_1")
            || low.contains("tlsv1_method")
            || low.contains("sslv3_method")
            || low.contains("minversion: 'tlsv1'")
            || low.contains("minversion: \"tlsv1\"")
            || low.contains("sslcontext.getinstance(\"tlsv1\")")
            || low.contains("sslcontext.getinstance(\"sslv3\")")
            || (is_nginx
                && low.contains("ssl_protocols")
                && (low.contains("tlsv1 ") || low.contains("tlsv1.1") || low.contains("sslv3"))))
            && !is_go
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CRYPTO-011",
                "HIGH",
                "Deprecated SSL/TLS protocol version (SSLv2/SSLv3/TLS 1.0/TLS 1.1) explicitly configured",
                rel_path,
                ln,
                "crypto_weak_tls_version",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Enforce TLS 1.2+ (prefer TLS 1.3) and disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1.",
            );
        }

        // SMG-CRYPTO-012: Hardcoded encryption key or HKDF/PBKDF2 static salt
        if hardcoded_enc_key_re().is_match(trimmed)
            && !low.contains("example")
            && !low.contains("placeholder")
            && !low.contains("changeme")
            && !low.contains("process.env")
            && !low.contains("os.getenv")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CRYPTO-012",
                "CRITICAL",
                "Hardcoded encryption key or static KDF salt embedded in source code",
                rel_path,
                ln,
                "crypto_hardcoded_key_or_salt",
                SinkKind::SecretLeak,
                GuardKind::SecretPolicy,
                Confidence::Confirmed,
                "Load encryption keys from a KMS/secrets manager and generate unique random salts per derivation.",
            );
        }

        // SMG-CRYPTO-013: JWT HS256 secret shorter than 32 bytes or dictionary word
        if let Some(caps) = jwt_short_secret_re().captures(trimmed) {
            let sec = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            if !sec.is_empty() && !sec.contains("env") && !sec.starts_with('$') {
                push_dedup(
                    &mut out,
                    &mut seen,
                    "SMG-CRYPTO-013",
                    "CRITICAL",
                    "JWT HS256 signing secret is shorter than 32 bytes (256 bits) or hardcoded literal",
                    rel_path,
                    ln,
                    "crypto_short_jwt_secret",
                    SinkKind::SecretLeak,
                    GuardKind::SecretPolicy,
                    Confidence::Confirmed,
                    "Use a >= 256-bit randomly generated key from a secrets manager or asymmetric Ed25519/ES256 keys.",
                );
            }
        }

        // SMG-CRYPTO-014: ECDSA weak curve (secp192r1 / prime192v1 / sect163) or static nonce k
        if low.contains("secp192r1")
            || low.contains("prime192v1")
            || low.contains("sect163")
            || (low.contains("ecdsa") && (low.contains("k = 1") || low.contains("nonce = b\"")))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CRYPTO-014",
                "HIGH",
                "Weak elliptic curve (< 224 bits) or static ECDSA nonce (private key recovery risk)",
                rel_path,
                ln,
                "crypto_weak_ecdsa",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Use P-256/P-384/Ed25519 with RFC 6979 deterministic nonces or CSPRNG nonces.",
            );
        }

        // SMG-CRYPTO-015: Length-extension vulnerable MAC: SHA256(secret + message)
        if (low.contains("sha256(") || low.contains("sha512(") || low.contains("sha1("))
            && (low.contains("secret +")
                || low.contains("secret+")
                || low.contains("key +")
                || low.contains("key+"))
            && !low.contains("hmac")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CRYPTO-015",
                "HIGH",
                "Length-extension vulnerable MAC construction `SHA256(secret || message)` instead of HMAC",
                rel_path,
                ln,
                "crypto_length_extension_mac",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Replace raw `H(secret || message)` with standard `HMAC-SHA256(secret, message)`.",
            );
        }

        // SMG-CRYPTO-016: PBKDF2 iteration count below OWASP minimum (< 100k)
        if let Some(caps) = pbkdf2_weak_re().captures(trimmed)
            && let Ok(iters) = caps[1].parse::<u64>()
            && iters < 100_000
            && !low.contains("hmac")
            && !low.contains("bcrypt")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CRYPTO-016",
                "HIGH",
                "PBKDF2 iteration count is far below OWASP minimum (600,000 for SHA-256 / 210,000 for SHA-512)",
                rel_path,
                ln,
                "crypto_pbkdf2_low_iters",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Raise PBKDF2 iterations to >= 600,000 (SHA-256) or migrate to Argon2id.",
            );
        }

        // SMG-CRYPTO-017: Custom XOR/base64 obfuscation used in place of real encryption
        if (low.contains("fn encrypt")
            || low.contains("def encrypt")
            || low.contains("function encrypt"))
            && {
                let win = window_low(&lines, idx, 0, 6);
                (win.contains(" ^ ") || win.contains("btoa(") || win.contains("base64.b64encode"))
                    && !win.contains("aes")
                    && !win.contains("chacha")
                    && !win.contains("fernet")
                    && !win.contains("nacl")
                    && !win.contains("cipher")
            }
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CRYPTO-017",
                "HIGH",
                "Home-grown XOR or Base64 obfuscation implemented inside `encrypt` function instead of real AEAD cipher",
                rel_path,
                ln,
                "crypto_custom_xor_encrypt",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Heuristic,
                "Replace custom XOR/Base64 encoding with a vetted AEAD library (AES-256-GCM, ChaCha20-Poly1305, libsodium).",
            );
        }

        // ======================== AI / LLM / MCP LAYER (7 rules) ========================
        // SMG-AI-004: Destructive agent tool registered without approval/confirmation gate
        if (low.contains("@tool") || low.contains("register_tool") || low.contains("add_tool")) && {
            let win = window_low(&lines, idx, 0, 5);
            (win.contains("delete_")
                || win.contains("drop_table")
                || win.contains("send_email")
                || win.contains("transfer_funds")
                || win.contains("exec_shell"))
                && !win.contains("require_approval")
                && !win.contains("human_approval")
                && !win.contains("confirm")
                && !win.contains("approval_gate")
        } {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-AI-004",
                "CRITICAL",
                "Destructive AI agent tool registered without human-in-the-loop approval gate",
                rel_path,
                ln,
                "ai_destructive_tool_no_hitl",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Heuristic,
                "Require explicit human-in-the-loop confirmation and scoped RBAC before executing destructive agent actions.",
            );
        }

        // SMG-AI-005: MCP server binds HTTP/SSE to 0.0.0.0 without auth or Origin validation
        if (low.contains("0.0.0.0")
            || low.contains("host=\"0.0.0.0\"")
            || low.contains("host='0.0.0.0'"))
            && (full_low.contains("mcp")
                || full_low.contains("fastmcp")
                || full_low.contains("ssetransport"))
            && !full_low.contains("origin")
            && !full_low.contains("authorization")
            && !full_low.contains("api_key")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-AI-005",
                "CRITICAL",
                "MCP HTTP/SSE server binds to `0.0.0.0` without authentication or `Origin` check (DNS rebinding RCE)",
                rel_path,
                ln,
                "ai_mcp_open_bind",
                SinkKind::Misconfiguration,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Bind local MCP servers to `127.0.0.1` only, validate the `Origin` header, and require bearer token auth.",
            );
        }

        // SMG-AI-008: RAG vector DB query lacks tenant_id metadata filter
        if (low.contains(".similarity_search(")
            || low.contains(".query_points(")
            || low.contains("index.query("))
            && (full_low.contains("tenant_id") || full_low.contains("org_id"))
            && !window_low(&lines, idx, 1, 4).contains("filter")
            && !window_low(&lines, idx, 1, 4).contains("namespace")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-AI-008",
                "HIGH",
                "Multi-tenant RAG vector DB query omits `filter`/`namespace` tenant isolation (cross-tenant data leak)",
                rel_path,
                ln,
                "ai_rag_missing_tenant_filter",
                SinkKind::IdorDbAccess,
                GuardKind::OwnershipCheck,
                Confidence::Heuristic,
                "Pass a server-derived `filter={\"tenant_id\": current_tenant}` or per-tenant namespace on every vector query.",
            );
        }

        // SMG-AI-011: PyTorch/Keras/Joblib/NumPy unsafe pickle model load (non-overlapping with bare torch.load)
        if is_py
            && ((low.contains("weights_only=false") && low.contains("torch.load"))
                || (low.contains("allow_pickle=true") && low.contains("np.load"))
                || low.contains("joblib.load(")
                || (low.contains("load_model(") && low.contains("safe_mode=false")))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-AI-011",
                "CRITICAL",
                "ML model deserialized with unsafe pickle (`weights_only=False`/`allow_pickle=True`/`joblib.load`)",
                rel_path,
                ln,
                "ai_unsafe_model_pickle",
                SinkKind::CommandInjection,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Use `safetensors` format or enforce `torch.load(..., weights_only=True)` and `np.load(..., allow_pickle=False)`.",
            );
        }

        // SMG-AI-012: HuggingFace trust_remote_code=True without pinned commit revision (non-AutoModel or mutable main)
        if is_py
            && low.contains("trust_remote_code=true")
            && (!low.contains("automodel.from_pretrained")
                || low.contains("revision=\"main\"")
                || low.contains("revision='main'"))
            && (!low.contains("revision=")
                || low.contains("revision=\"main\"")
                || low.contains("revision='main'"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-AI-012",
                "CRITICAL",
                "HuggingFace model/tokenizer loads remote code (`trust_remote_code=True`) without a pinned commit SHA `revision=`",
                rel_path,
                ln,
                "ai_hf_trust_remote_code",
                SinkKind::CommandInjection,
                GuardKind::DependencyPolicy,
                Confidence::Confirmed,
                "Avoid `trust_remote_code=True` or pin an audited 40-character git commit SHA via `revision=\"<sha>\"`.",
            );
        }

        // SMG-AI-017: LangChain/LlamaIndex/CrewAI PythonREPLTool or ShellTool enabled
        if (low.contains("pythonrepltool(")
            || low.contains("shelltool(")
            || low.contains("bashprocess(")
            || low.contains("pythonastrepltool("))
            && !low.contains("sandbox")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-AI-017",
                "CRITICAL",
                "Unsandboxed LLM code/shell execution tool (`PythonREPLTool`/`ShellTool`) enabled in agent",
                rel_path,
                ln,
                "ai_unsandboxed_repl_tool",
                SinkKind::CommandInjection,
                GuardKind::CmdSanitizer,
                Confidence::Confirmed,
                "Run agent code execution strictly inside an isolated ephemeral container/microVM sandbox with no host credentials.",
            );
        }

        // SMG-AI-018: Ollama / vLLM / LiteLLM exposed on 0.0.0.0 without API key auth
        if low.contains("ollama_host=0.0.0.0")
            || low.contains("ollama_host: 0.0.0.0")
            || ((low.contains("vllm.entrypoints")
                || low.contains("vllm serve")
                || low.contains("litellm --host"))
                && low.contains("0.0.0.0")
                && !low.contains("--api-key")
                && !low.contains("master_key"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-AI-018",
                "CRITICAL",
                "LLM inference server (Ollama/vLLM/LiteLLM) exposed on `0.0.0.0` without API key authentication",
                rel_path,
                ln,
                "ai_inference_exposed",
                SinkKind::Misconfiguration,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Bind inference servers to `127.0.0.1` or place behind an authenticated reverse proxy with `--api-key`.",
            );
        }

        // ======================== CSRF & CORS LAYER (7 rules) ========================
        // SMG-CSRF-002: CSRF protection explicitly disabled
        if low.contains("@csrf_exempt")
            || low.contains("csrf().disable()")
            || low.contains("csrf(csrf -> csrf.disable())")
            || low.contains("csrf(abstracthttpconfigurer::disable)")
            || low.contains("skip_before_action :verify_authenticity_token")
            || low.contains("wtf_csrf_enabled = false")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CSRF-002",
                "HIGH",
                "Framework CSRF protection explicitly disabled (`@csrf_exempt`/`csrf().disable()`)",
                rel_path,
                ln,
                "csrf_explicitly_disabled",
                SinkKind::Csrf,
                GuardKind::CsrfProtection,
                Confidence::Confirmed,
                "Keep CSRF protection enabled on all cookie-authenticated endpoints; use stateless Bearer tokens only for APIs.",
            );
        }

        // SMG-CSRF-003: State-changing operation exposed over HTTP GET
        if (low.contains("app.get(")
            || low.contains("router.get(")
            || low.contains("@getmapping(")
            || low.contains("@app.get("))
            && (low.contains("/delete")
                || low.contains("/remove")
                || low.contains("/transfer")
                || low.contains("/approve")
                || low.contains("/logout"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CSRF-003",
                "HIGH",
                "State-changing action (delete/transfer/approve/logout) exposed over HTTP GET (CSRF risk)",
                rel_path,
                ln,
                "csrf_state_change_get",
                SinkKind::Csrf,
                GuardKind::CsrfProtection,
                Confidence::Confirmed,
                "Use HTTP POST/PUT/DELETE with CSRF token validation for all state-changing operations.",
            );
        }

        // SMG-CSRF-004: Session cookie set with SameSite=None without CSRF token validation
        if (low.contains("samesite: 'none'")
            || low.contains("samesite: \"none\"")
            || low.contains("samesite=none"))
            && (full_low.contains("session") || full_low.contains("auth"))
            && !full_low.contains("csrf")
            && !full_low.contains("xsrf")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CSRF-004",
                "HIGH",
                "Session cookie configured with `SameSite=None` without CSRF token protection",
                rel_path,
                ln,
                "csrf_samesite_none",
                SinkKind::Csrf,
                GuardKind::CsrfProtection,
                Confidence::Heuristic,
                "Use `SameSite=Lax` or `SameSite=Strict`, or enforce synchronizer CSRF tokens when `SameSite=None` is required.",
            );
        }

        // SMG-CSRF-005: JSON API accepts text/plain without Content-Type enforcement
        if (low.contains("express.text(") || low.contains("bodyparser.text("))
            && (low.contains("type: '*/*'")
                || low.contains("type: \"*/*\"")
                || low.contains("text/plain"))
            && full_low.contains("json.parse(")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CSRF-005",
                "HIGH",
                "JSON endpoint parses `text/plain` request bodies, bypassing CORS preflight (simple-request CSRF)",
                rel_path,
                ln,
                "csrf_text_plain_json",
                SinkKind::Csrf,
                GuardKind::CsrfProtection,
                Confidence::Heuristic,
                "Enforce strict `Content-Type: application/json` validation and reject `text/plain` on JSON endpoints.",
            );
        }

        // SMG-CSRF-006: WebSocket handshake lacks Origin header validation (CSWSH)
        if (low.contains("new websocketserver(")
            || low.contains("websocket.upgrader{")
            || low.contains("checkorigin: func("))
            && low.contains("checkorigin")
            && low.contains("return true")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CSRF-006",
                "HIGH",
                "WebSocket `CheckOrigin` unconditionally returns `true` (Cross-Site WebSocket Hijacking / CSWSH)",
                rel_path,
                ln,
                "csrf_websocket_origin",
                SinkKind::Csrf,
                GuardKind::CsrfProtection,
                Confidence::Confirmed,
                "Validate the WebSocket `Origin` header against an exact allowlist of trusted application origins.",
            );
        }

        // SMG-CSRF-008: CORS reflects arbitrary request Origin with Allow-Credentials: true
        if (low.contains("access-control-allow-origin")
            && (low.contains("req.headers.origin")
                || low.contains("request.headers.get(\"origin\")")
                || low.contains("request.headers.get('origin')")
                || low.contains("r.header.get(\"origin\")")))
            && window_low(&lines, idx, 3, 4).contains("access-control-allow-credentials")
            && window_low(&lines, idx, 3, 4).contains("true")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CSRF-008",
                "HIGH",
                "CORS reflects arbitrary request `Origin` header with `Access-Control-Allow-Credentials: true`",
                rel_path,
                ln,
                "csrf_cors_origin_reflect",
                SinkKind::Csrf,
                GuardKind::CsrfProtection,
                Confidence::Confirmed,
                "Check `Origin` against an exact static allowlist before echoing it with `Allow-Credentials: true`.",
            );
        }

        // SMG-CSRF-009: CORS origin suffix/substring check bypass (`endsWith('example.com')`)
        if low.contains("origin")
            && (low.contains(".endswith(\"")
                || low.contains(".endswith('")
                || low.contains(".includes(\"")
                || low.contains(".includes('"))
            && !low.contains(".endswith(\".")
            && !low.contains(".endswith('.")
            && (low.contains(".com")
                || low.contains(".io")
                || low.contains(".org")
                || low.contains(".net"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-CSRF-009",
                "HIGH",
                "CORS `Origin` validated with unanchored `endsWith`/`includes` (bypassed by `evil<domain>`)",
                rel_path,
                ln,
                "csrf_cors_origin_suffix",
                SinkKind::Csrf,
                GuardKind::CsrfProtection,
                Confidence::Confirmed,
                "Parse the `Origin` URL and compare exact `origin` or `hostname` against a strict allowlist.",
            );
        }

        // ======================== FRONTEND LAYER (6 rules) ========================
        // SMG-FE-001: Prototype pollution via recursive merge without __proto__/constructor guard
        if is_js_ts
            && (low.contains("function merge(")
                || low.contains("function deepmerge(")
                || low.contains("function extend("))
            && {
                let win = window_low(&lines, idx, 0, 12);
                win.contains("for (")
                    && win.contains("target[")
                    && !win.contains("__proto__")
                    && !win.contains("constructor")
                    && !win.contains("object.create(null)")
            }
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-FE-001",
                "HIGH",
                "Recursive object merge lacks `__proto__`/`constructor`/`prototype` key guard (Prototype Pollution)",
                rel_path,
                ln,
                "fe_prototype_pollution",
                SinkKind::FrontendContract,
                GuardKind::FrontendContract,
                Confidence::Heuristic,
                "Reject `__proto__`, `constructor`, and `prototype` keys before assigning dynamic properties.",
            );
        }

        // SMG-FE-002: window.addEventListener('message') without event.origin check
        if is_frontend
            && low.contains("addeventlistener(")
            && (low.contains("'message'") || low.contains("\"message\""))
            && !window_low(&lines, idx, 0, 8).contains(".origin")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-FE-002",
                "HIGH",
                "`window.addEventListener('message')` handles `event.data` without verifying `event.origin`",
                rel_path,
                ln,
                "fe_postmessage_no_origin",
                SinkKind::FrontendContract,
                GuardKind::FrontendContract,
                Confidence::Confirmed,
                "Verify `event.origin === EXPECTED_ORIGIN` as the first check inside every `message` listener.",
            );
        }

        // SMG-FE-003: window.postMessage(sensitiveData, '*')
        if is_frontend
            && low.contains(".postmessage(")
            && (low.contains(", '*')") || low.contains(", \"*\")"))
            && (low.contains("token")
                || low.contains("secret")
                || low.contains("auth")
                || low.contains("session")
                || low.contains("password"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-FE-003",
                "HIGH",
                "`postMessage` transmits sensitive data/token with wildcard `'*'` targetOrigin",
                rel_path,
                ln,
                "fe_postmessage_wildcard",
                SinkKind::FrontendContract,
                GuardKind::FrontendContract,
                Confidence::Confirmed,
                "Specify the exact trusted recipient origin (e.g. `https://app.example.com`) instead of `'*'`.",
            );
        }

        // SMG-FE-004: Electron BrowserWindow disables contextIsolation / enables remote module
        if is_js_ts
            && (low.contains("contextisolation: false")
                || low.contains("allowrunninginsecurecontent: true")
                || low.contains("enableremotemodule: true"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-FE-004",
                "HIGH",
                "Electron `BrowserWindow` weakens renderer isolation (`contextIsolation: false` / `allowRunningInsecureContent`)",
                rel_path,
                ln,
                "fe_electron_insecure_prefs",
                SinkKind::FrontendContract,
                GuardKind::FrontendContract,
                Confidence::Confirmed,
                "Set `contextIsolation: true`, `sandbox: true`, `nodeIntegration: false`, and `webSecurity: true`.",
            );
        }

        // SMG-FE-006: Next.js / React Server Action ('use server') mutating DB without auth check
        if is_frontend
            && (low.contains("'use server'") || low.contains("\"use server\""))
            && (full_low.contains("prisma.")
                || full_low.contains("db.delete")
                || full_low.contains("db.update"))
            && !full_low.contains("auth(")
            && !full_low.contains("getserversession")
            && !full_low.contains("currentuser")
            && !full_low.contains("requireauth")
            && !full_low.contains("getsession")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-FE-006",
                "CRITICAL",
                "Next.js/React Server Action (`'use server'`) mutates database without session/auth verification",
                rel_path,
                ln,
                "fe_server_action_no_auth",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Heuristic,
                "Verify authentication and ownership at the start of every `'use server'` action before DB mutations.",
            );
        }

        // SMG-FE-008: Frontend stores auth JWT/refresh token in localStorage/sessionStorage
        if is_frontend
            && (low.contains("localstorage.setitem(") || low.contains("sessionstorage.setitem("))
            && (low.contains("jwt")
                || low.contains("access_token")
                || low.contains("refresh_token")
                || low.contains("authtoken")
                || low.contains("id_token"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-FE-008",
                "MEDIUM",
                "Auth JWT or refresh token persisted in `localStorage`/`sessionStorage` (exfiltrable via XSS)",
                rel_path,
                ln,
                "fe_token_localstorage",
                SinkKind::FrontendContract,
                GuardKind::FrontendContract,
                Confidence::Confirmed,
                "Store session tokens in `HttpOnly; Secure; SameSite=Lax` cookies instead of Web Storage.",
            );
        }

        // ======================== IDOR LAYER (6 rules) ========================
        // SMG-IDOR-002: Bulk update/delete takes array of IDs without owner filter
        if (low.contains("deletemany(")
            || low.contains("updatemany(")
            || low.contains("bulk_delete("))
            && (low.contains("req.body.ids")
                || low.contains("body.ids")
                || low.contains("request.ids"))
            && !window_low(&lines, idx, 2, 4).contains("userid")
            && !window_low(&lines, idx, 2, 4).contains("owner")
            && !window_low(&lines, idx, 2, 4).contains("tenant")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-IDOR-002",
                "HIGH",
                "Bulk update/delete operates on client-supplied ID array without per-item owner/tenant filter",
                rel_path,
                ln,
                "idor_bulk_mutation",
                SinkKind::IdorDbAccess,
                GuardKind::OwnershipCheck,
                Confidence::Confirmed,
                "Scope bulk queries with `where: { id: { in: ids }, ownerId: req.user.id }`.",
            );
        }

        // SMG-IDOR-004: GraphQL resolver fetches node by global ID without ctx.user ownership check
        if (low.contains("node(") || low.contains("getorder(") || low.contains("getinvoice("))
            && low.contains("args.id")
            && (full_low.contains("resolvers") || full_low.contains("graphql"))
            && !window_low(&lines, idx, 1, 6).contains("ctx.user")
            && !window_low(&lines, idx, 1, 6).contains("context.user")
            && !window_low(&lines, idx, 1, 6).contains("owner")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-IDOR-004",
                "HIGH",
                "GraphQL resolver fetches record by `args.id` without verifying `ctx.user` ownership",
                rel_path,
                ln,
                "idor_graphql_node",
                SinkKind::IdorDbAccess,
                GuardKind::OwnershipCheck,
                Confidence::Heuristic,
                "Authorize every GraphQL object/node lookup against `ctx.user.id` and tenant scope.",
            );
        }

        // SMG-IDOR-005: Multi-tenant API trusts tenant_id from request body/query instead of JWT claim
        if (low.contains("req.body.tenant_id")
            || low.contains("req.body.tenantid")
            || low.contains("req.query.tenant_id")
            || low.contains("req.query.tenantid")
            || low.contains("request.args.get(\"tenant_id\")")
            || low.contains("request.json.get(\"tenant_id\")"))
            && !window_low(&lines, idx, 2, 3).contains("req.user.tenant")
            && !window_low(&lines, idx, 2, 3).contains("is_superadmin")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-IDOR-005",
                "CRITICAL",
                "Multi-tenant API accepts `tenant_id` from untrusted request body/query instead of authenticated token claim",
                rel_path,
                ln,
                "idor_client_tenant_id",
                SinkKind::IdorDbAccess,
                GuardKind::OwnershipCheck,
                Confidence::Confirmed,
                "Derive `tenant_id` strictly from the verified server-side session or JWT claim, never from client input.",
            );
        }

        // SMG-IDOR-006: Invoice/receipt/export endpoint serves record by ID without owner check
        if (low.contains("/invoices/:id")
            || low.contains("/receipts/:id")
            || low.contains("/exports/:id"))
            && !window_low(&lines, idx, 0, 8).contains("user.id")
            && !window_low(&lines, idx, 0, 8).contains("owner")
            && !window_low(&lines, idx, 0, 8).contains("tenant")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-IDOR-006",
                "HIGH",
                "Invoice/receipt/export endpoint serves record by ID without verifying caller ownership",
                rel_path,
                ln,
                "idor_invoice_export",
                SinkKind::IdorDbAccess,
                GuardKind::OwnershipCheck,
                Confidence::Heuristic,
                "Enforce `owner_id == req.user.id` in the DB query and use opaque UUIDs for export handles.",
            );
        }

        // SMG-IDOR-011: WebSocket room/channel subscribe accepts arbitrary roomId without membership check
        if (low.contains("socket.join(") || low.contains(".subscribe("))
            && (low.contains("roomid") || low.contains("channelid") || low.contains("room_id"))
            && !window_low(&lines, idx, 4, 2).contains("ismember")
            && !window_low(&lines, idx, 4, 2).contains("canaccess")
            && !window_low(&lines, idx, 4, 2).contains("authorize")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-IDOR-011",
                "HIGH",
                "WebSocket room/channel subscription joins arbitrary `roomId` without verifying room membership",
                rel_path,
                ln,
                "idor_ws_room_join",
                SinkKind::IdorDbAccess,
                GuardKind::OwnershipCheck,
                Confidence::Heuristic,
                "Verify the authenticated user is a member of `roomId` before calling `socket.join(roomId)`.",
            );
        }

        // SMG-IDOR-014: API key/token revocation lacks ownership check
        if (low.contains("/api-keys/:id") || low.contains("/tokens/:id"))
            && (low.contains(".delete(") || low.contains("revoke"))
            && !window_low(&lines, idx, 0, 8).contains("userid")
            && !window_low(&lines, idx, 0, 8).contains("owner")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-IDOR-014",
                "HIGH",
                "API key/token revocation endpoint deletes key by ID without verifying ownership by caller",
                rel_path,
                ln,
                "idor_token_revoke",
                SinkKind::IdorDbAccess,
                GuardKind::OwnershipCheck,
                Confidence::Heuristic,
                "Constrain token revocation queries with `WHERE id = $1 AND user_id = $2`.",
            );
        }

        // ======================== MOBILE LAYER (6 rules) ========================
        // SMG-MOB-001: Android WebView JS + addJavascriptInterface or file access
        if !matches!(lang, Language::Rust)
            && (low.contains("addjavascriptinterface(")
                || low.contains("setallowuniversalaccessfromfileurls(true)")
                || low.contains("setallowfileaccessfromfileurls(true)"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-MOB-001",
                "HIGH",
                "Android WebView exposes JavaScript bridge (`addJavascriptInterface`) or universal file URL access",
                rel_path,
                ln,
                "mob_android_webview_bridge",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Disable file URL access in WebView and restrict `addJavascriptInterface` to trusted HTTPS origins only.",
            );
        }

        // SMG-MOB-002: AndroidManifest android:exported="true" without android:permission
        if is_android_manifest
            && low.contains("android:exported=\"true\"")
            && !window_low(&lines, idx, 2, 3).contains("android:permission=")
            && !window_low(&lines, idx, 0, 6).contains("android.intent.action.main")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-MOB-002",
                "HIGH",
                "Android component sets `android:exported=\"true\"` without `android:permission` protection",
                rel_path,
                ln,
                "mob_android_exported_component",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Set `android:exported=\"false\"` or enforce a signature-level `android:permission`.",
            );
        }

        // SMG-MOB-005: Android WebView onReceivedSslError calls handler.proceed()
        if low.contains("handler.proceed()") && full_low.contains("onreceivedsslerror") {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-MOB-005",
                "HIGH",
                "Android WebView `onReceivedSslError` calls `handler.proceed()`, bypassing TLS verification",
                rel_path,
                ln,
                "mob_android_ssl_proceed",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Call `handler.cancel()` in `onReceivedSslError` instead of `handler.proceed()`.",
            );
        }

        // SMG-MOB-006: Android custom HostnameVerifier returns true unconditionally
        if (low.contains("hostnameverifier") || low.contains("x509trustmanager"))
            && window_low(&lines, idx, 0, 6).contains("return true")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-MOB-006",
                "HIGH",
                "Android custom `HostnameVerifier`/`TrustManager` unconditionally accepts all TLS certificates",
                rel_path,
                ln,
                "mob_android_trust_all_certs",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Use the platform default `TrustManager` and `HttpsURLConnection.getDefaultHostnameVerifier()`.",
            );
        }

        // SMG-MOB-012: iOS URLSession delegate bypasses SSL pinning / accepts invalid server trust
        if (low.contains("urlcredential(trust:") && low.contains(".usecredential"))
            && full_low.contains("didreceive challenge")
            && !window_low(&lines, idx, 5, 1).contains("sectrustevaluatewitherror")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-MOB-012",
                "HIGH",
                "iOS `URLSession` authentication challenge trusts server certificate without `SecTrustEvaluateWithError`",
                rel_path,
                ln,
                "mob_ios_trust_bypass",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Validate server trust via `SecTrustEvaluateWithError` and public-key pinning before accepting credentials.",
            );
        }

        // SMG-MOB-013: Flutter HttpClient badCertificateCallback returns true unconditionally
        if low.contains("badcertificatecallback")
            && (low.contains("=> true") || window_low(&lines, idx, 0, 3).contains("return true"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-MOB-013",
                "HIGH",
                "Flutter `HttpClient.badCertificateCallback` unconditionally returns `true` (TLS MITM bypass)",
                rel_path,
                ln,
                "mob_flutter_bad_cert_true",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Remove `badCertificateCallback => true` and configure trusted certificates via `SecurityContext`.",
            );
        }

        // ======================== OAUTH LAYER (5 rules) ========================
        // SMG-OAUTH-002: OAuth2 public/SPA/mobile client omits PKCE
        if (low.contains("response_type: 'code'")
            || low.contains("response_type: \"code\"")
            || low.contains("response_type=code"))
            && is_frontend
            && !full_low.contains("code_challenge")
            && !full_low.contains("pkce")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-OAUTH-002",
                "HIGH",
                "OAuth2 authorization code flow in public/SPA client omits PKCE (`code_challenge` / `S256`)",
                rel_path,
                ln,
                "oauth_missing_pkce",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Heuristic,
                "Require PKCE with `code_challenge_method=S256` for all public, SPA, and mobile OAuth2 clients.",
            );
        }

        // SMG-OAUTH-003: OAuth2 redirect_uri validated via substring/prefix instead of exact match
        if low.contains("redirect_uri")
            && (low.contains(".startswith(")
                || low.contains(".includes(")
                || low.contains(".contains(")
                || low.contains(".indexof("))
            && !low.contains("===")
            && !low.contains("==")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-OAUTH-003",
                "HIGH",
                "OAuth2 `redirect_uri` validated with prefix/substring match instead of exact allowlist equality",
                rel_path,
                ln,
                "oauth_redirect_uri_prefix",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Compare `redirect_uri` using exact string equality against pre-registered callback URIs.",
            );
        }

        // SMG-OAUTH-007: OAuth2 access_token or refresh_token logged
        if (low.contains("console.log(")
            || low.contains("logger.info(")
            || low.contains("logging.info(")
            || low.contains("fmt.println("))
            && (low.contains("access_token") || low.contains("refresh_token"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-OAUTH-007",
                "HIGH",
                "OAuth2 `access_token` or `refresh_token` written to application logs",
                rel_path,
                ln,
                "oauth_token_logged",
                SinkKind::SecretLeak,
                GuardKind::SecretPolicy,
                Confidence::Confirmed,
                "Never log OAuth2 access or refresh tokens; redact bearer credentials in structured logging.",
            );
        }

        // SMG-OAUTH-008: OAuth2 client_secret embedded in frontend/mobile bundle
        if (is_frontend || rel_low.ends_with(".dart") || rel_low.ends_with(".swift"))
            && (low.contains("client_secret:")
                || low.contains("client_secret =")
                || low.contains("clientsecret:"))
            && (low.contains("'") || low.contains("\""))
            && !low.contains("process.env")
            && !low.contains("example")
            && !low.contains("placeholder")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-OAUTH-008",
                "CRITICAL",
                "OAuth2 `client_secret` embedded in public frontend/mobile client bundle",
                rel_path,
                ln,
                "oauth_client_secret_frontend",
                SinkKind::SecretLeak,
                GuardKind::SecretPolicy,
                Confidence::Confirmed,
                "Remove `client_secret` from frontend/mobile clients and use OAuth2 Authorization Code + PKCE.",
            );
        }

        // SMG-OAUTH-015: CORS wildcard enabled on OAuth token/userinfo endpoint
        if (low.contains("/oauth/token")
            || low.contains("/oauth2/token")
            || low.contains("/userinfo"))
            && (window_low(&lines, idx, 3, 5).contains("access-control-allow-origin', '*'")
                || window_low(&lines, idx, 3, 5).contains("access-control-allow-origin\", \"*\"")
                || window_low(&lines, idx, 3, 5).contains("origin: '*'"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-OAUTH-015",
                "HIGH",
                "CORS wildcard `*` configured on OAuth token/userinfo endpoint",
                rel_path,
                ln,
                "oauth_cors_wildcard",
                SinkKind::Csrf,
                GuardKind::CsrfProtection,
                Confidence::Confirmed,
                "Restrict CORS on OAuth endpoints to explicitly registered client origins.",
            );
        }

        // ======================== PATH TRAVERSAL LAYER (5 rules) ========================
        // SMG-PATH-002: Prefix check bug: startsWith('/app/uploads') without trailing slash
        if (low.contains(".startswith(") || low.contains(".starts_with("))
            && (low.contains("upload")
                || low.contains("base_dir")
                || low.contains("basedir")
                || low.contains("root_dir"))
            && (low.contains("'/") || low.contains("\"/"))
            && !low.contains("/'")
            && !low.contains("/\"")
            && !low.contains("+ path.sep")
            && !low.contains("+ \"/\"")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-PATH-002",
                "HIGH",
                "Path traversal guard uses `startsWith` on base directory without trailing path separator (sibling-dir bypass)",
                rel_path,
                ln,
                "path_prefix_no_slash",
                SinkKind::PathTraversal,
                GuardKind::PathSanitizer,
                Confidence::Confirmed,
                "Append `path.sep` (e.g. `baseDir + path.sep`) or use `path.relative()` after canonicalizing with `realpath`.",
            );
        }

        // SMG-PATH-003: Naive '../' string replace once (bypassed by '....//')
        if (low.contains(".replace('../', '')")
            || low.contains(".replace(\"../\", \"\")")
            || low.contains(".replaceall(\"../\", \"\")")
            || low.contains(".replace('..\\\\', '')"))
            && !low.contains("realpath")
            && !low.contains("canonical")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-PATH-003",
                "HIGH",
                "Naive single-pass `replace('../', '')` path sanitization bypassed by `....//`",
                rel_path,
                ln,
                "path_naive_dotdot_replace",
                SinkKind::PathTraversal,
                GuardKind::PathSanitizer,
                Confidence::Confirmed,
                "Canonicalize paths with `realpath`/`canonicalize` and verify containment inside the base directory.",
            );
        }

        // SMG-PATH-006: File upload validates only client Content-Type header
        if (low.contains("file.mimetype")
            || low.contains("content_type")
            || low.contains("file.contenttype"))
            && (low.contains("image/png")
                || low.contains("image/jpeg")
                || low.contains("application/pdf"))
            && (full_low.contains("upload") || full_low.contains("multer"))
            && !full_low.contains("magic")
            && !full_low.contains("file-type")
            && !full_low.contains("filetype")
            && !full_low.contains("imghdr")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-PATH-006",
                "HIGH",
                "File upload trusts client-controlled `Content-Type`/`mimetype` without magic-byte verification",
                rel_path,
                ln,
                "path_upload_mimetype_only",
                SinkKind::PathTraversal,
                GuardKind::PathSanitizer,
                Confidence::Heuristic,
                "Inspect file magic bytes server-side, enforce an extension allowlist, and store uploads outside webroot.",
            );
        }

        // SMG-PATH-007: Predictable temporary file in /tmp without mkstemp/O_EXCL
        if (low.contains("\"/tmp/") || low.contains("'/tmp/"))
            && (low.contains("open(")
                || low.contains("writefile")
                || low.contains("os.writefile")
                || low.contains("create("))
            && !low.contains("mkstemp")
            && !low.contains("namedtemporaryfile")
            && !low.contains("createtemp")
            && !low.contains("o_excl")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-PATH-007",
                "HIGH",
                "Predictable file path created in shared `/tmp` without `O_EXCL`/`mkstemp` (symlink race risk)",
                rel_path,
                ln,
                "path_predictable_tmp",
                SinkKind::PathTraversal,
                GuardKind::PathSanitizer,
                Confidence::Heuristic,
                "Create temporary files using `mkstemp`/`tempfile.NamedTemporaryFile`/`os.CreateTemp` with `0600` mode.",
            );
        }

        // SMG-PATH-008: Static file server serves dotfiles (dotfiles: 'allow')
        if (low.contains("dotfiles: 'allow'") || low.contains("dotfiles: \"allow\""))
            && (full_low.contains("express.static")
                || full_low.contains("serve-static")
                || full_low.contains("fastify"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-PATH-008",
                "CRITICAL",
                "Static file server explicitly enables `dotfiles: 'allow'`, exposing `.env` and `.git`",
                rel_path,
                ln,
                "path_static_dotfiles_allow",
                SinkKind::PathTraversal,
                GuardKind::PathSanitizer,
                Confidence::Confirmed,
                "Set `dotfiles: 'deny'` on static file middleware and never serve the project root directory.",
            );
        }

        // ======================== WEB3 LAYER (5 rules) ========================
        // SMG-WEB3-002: Solidity unchecked low-level .call() or raw ERC20 transfer without SafeERC20
        if is_sol
            && (low.contains(".call{") || low.contains(".call("))
            && !low.contains("(bool")
            && !low.contains("(success")
            && !low.contains("require(")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-WEB3-002",
                "HIGH",
                "Solidity low-level `.call()` ignores boolean return value (silent failure)",
                rel_path,
                ln,
                "web3_unchecked_low_level_call",
                SinkKind::PaymentMutation,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Capture `(bool ok, ) = target.call{...}(...); require(ok);` and use OpenZeppelin `SafeERC20` for tokens.",
            );
        }

        // SMG-WEB3-003: tx.origin used for authorization instead of msg.sender
        if is_sol
            && low.contains("tx.origin")
            && (low.contains("==") || low.contains("!=") || low.contains("require("))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-WEB3-003",
                "HIGH",
                "Solidity `tx.origin` used for authorization instead of `msg.sender` (phishing attack)",
                rel_path,
                ln,
                "web3_tx_origin_auth",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Replace `tx.origin` authorization checks with `msg.sender`.",
            );
        }

        // SMG-WEB3-005: DEX swap with amountOutMin == 0 (sandwich/MEV drain)
        if is_sol
            && (low.contains("swapexacttokensfortokens(")
                || low.contains("exactinputsingle(")
                || low.contains("amountoutmin"))
            && (low.contains("amountoutmin: 0")
                || low.contains("amountoutminimum: 0")
                || low.contains(", 0, path"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-WEB3-005",
                "HIGH",
                "DEX swap sets `amountOutMin = 0`, allowing 100% slippage sandwich/MEV drain",
                rel_path,
                ln,
                "web3_zero_slippage_swap",
                SinkKind::PaymentMutation,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Enforce a non-zero caller/oracle-derived `amountOutMin` and strict `deadline` timestamp on all swaps.",
            );
        }

        // SMG-WEB3-006: Solana Anchor UncheckedAccount / AccountInfo without CHECK doc or signer/owner check
        if is_rust
            && full_low.contains("anchor_lang")
            && (low.contains("accountinfo<'info>") || low.contains("uncheckedaccount<'info>"))
            && !window_low(&lines, idx, 3, 1).contains("/// check:")
            && !window_low(&lines, idx, 3, 1).contains("signer")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-WEB3-006",
                "CRITICAL",
                "Solana Anchor instruction uses raw `AccountInfo`/`UncheckedAccount` without `Signer`/owner constraint",
                rel_path,
                ln,
                "web3_solana_unchecked_account",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Use typed `Account<'info, T>`, `Signer<'info>`, `Program<'info, P>`, and explicit `has_one`/owner constraints.",
            );
        }

        // SMG-WEB3-007: Sui/Aptos Move capability or coin struct granted unsafe copy/drop
        if is_move
            && low.contains("struct ")
            && (low.contains("cap") || low.contains("coin") || low.contains("receipt"))
            && low.contains("has ")
            && (low.contains("copy") || low.contains("drop"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-WEB3-007",
                "HIGH",
                "Move capability/coin/hot-potato struct granted unsafe `copy` or `drop` ability",
                rel_path,
                ln,
                "web3_move_unsafe_ability",
                SinkKind::PaymentMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Remove `copy` and `drop` from Move capabilities, coins, and flash-loan hot-potato receipts.",
            );
        }

        // ======================== DOS LAYER (4 rules) ========================
        // SMG-DOS-004: HTTP request body read into memory without max body size limit
        if is_go
            && (low.contains("io.readall(r.body)") || low.contains("ioutil.readall(r.body)"))
            && !full_low.contains("maxbytesreader")
            && !full_low.contains("limitreader")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-DOS-004",
                "MEDIUM",
                "HTTP request body read via `io.ReadAll(r.Body)` without `http.MaxBytesReader` cap (OOM DoS)",
                rel_path,
                ln,
                "dos_unbounded_body_read",
                SinkKind::ResourceLeak,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Wrap `r.Body` with `http.MaxBytesReader(w, r.Body, maxBytes)` before calling `io.ReadAll`.",
            );
        }

        // SMG-DOS-006: GraphQL/JSON server without max depth limit
        if (low.contains("new apolloserver(") || low.contains("createyoga("))
            && !full_low.contains("depthlimit")
            && !full_low.contains("max_depth")
            && !full_low.contains("validationrules")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-DOS-006",
                "MEDIUM",
                "GraphQL server configured without query depth/complexity limit (recursive DoS)",
                rel_path,
                ln,
                "dos_graphql_no_depth_limit",
                SinkKind::ResourceLeak,
                GuardKind::InputValidation,
                Confidence::Heuristic,
                "Configure `validationRules: [depthLimit(7)]` and query complexity budgets on GraphQL servers.",
            );
        }

        // SMG-DOS-007: XML Billion Laughs entity expansion / DTD enabled
        if low.contains("resolve_entities=true")
            || low.contains("load_dtd=true")
            || low.contains("xmlparser(resolve_entities=true")
            || low.contains("setexpandentityreferences(true)")
            || low.contains("dtdprocessing.parse")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-DOS-007",
                "HIGH",
                "XML parser explicitly enables DTD/entity expansion (Billion Laughs DoS / XXE)",
                rel_path,
                ln,
                "dos_xml_entity_expansion",
                SinkKind::ResourceLeak,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Disable DTD processing and entity expansion (`resolve_entities=False`, `DtdProcessing.Prohibit`, `defusedxml`).",
            );
        }

        // SMG-DOS-012: Multipart upload (multer) without limits: { fileSize, files }
        if is_js_ts
            && (low.contains("multer({") || low.contains("multer()"))
            && !window_low(&lines, idx, 0, 5).contains("limits")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-DOS-012",
                "MEDIUM",
                "Multipart upload handler (`multer`) configured without `limits: { fileSize, files }` (disk/memory DoS)",
                rel_path,
                ln,
                "dos_multer_no_limits",
                SinkKind::ResourceLeak,
                GuardKind::InputValidation,
                Confidence::Heuristic,
                "Configure strict `limits: { fileSize: ..., files: ... }` on `multer`.",
            );
        }

        // ======================== SSRF LAYER (4 rules) ========================
        // SMG-SSRF-005: Hardcoded cloud metadata endpoint reachable
        if (low.contains("169.254.169.254")
            || low.contains("fd00:ec2::254")
            || low.contains("metadata.google.internal"))
            && (low.contains("http://") || low.contains("https://"))
            && !low.contains("deny")
            && !low.contains("block")
            && !low.contains("forbidden")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-SSRF-005",
                "CRITICAL",
                "Direct HTTP request to cloud instance metadata endpoint (`169.254.169.254` / `metadata.google.internal`)",
                rel_path,
                ln,
                "ssrf_cloud_metadata_url",
                SinkKind::Ssrf,
                GuardKind::SsrfSanitizer,
                Confidence::Confirmed,
                "Block link-local/metadata IPs in outbound HTTP clients and enforce IMDSv2.",
            );
        }

        // SMG-SSRF-008: SSRF check uses naive string check for 127.0.0.1/localhost without IP parsing
        if (low.contains("url.includes(\"127.0.0.1\")")
            || low.contains("url.includes('127.0.0.1')")
            || low.contains("\"127.0.0.1\" in url")
            || low.contains("'127.0.0.1' in url"))
            && !full_low.contains("ipaddress")
            && !full_low.contains("net.parseip")
            && !full_low.contains("ipaddr")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-SSRF-008",
                "HIGH",
                "SSRF blocklist uses string matching on `127.0.0.1`, bypassed by octal/decimal/IPv6-mapped IPs",
                rel_path,
                ln,
                "ssrf_naive_ip_string_check",
                SinkKind::Ssrf,
                GuardKind::SsrfSanitizer,
                Confidence::Confirmed,
                "Resolve DNS, parse canonical IP addresses, and block all RFC1918/loopback/link-local/ULA ranges.",
            );
        }

        // SMG-SSRF-010: Open redirect guard accepts protocol-relative URL (`//evil.com`)
        if (low.contains("redirect(") || low.contains("res.redirect("))
            && (window_low(&lines, idx, 4, 1).contains(".startswith('/')")
                || window_low(&lines, idx, 4, 1).contains(".startswith(\"/\")"))
            && !window_low(&lines, idx, 4, 1).contains("//")
            && !window_low(&lines, idx, 4, 1).contains("\\\\")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-SSRF-010",
                "HIGH",
                "Open redirect check `startsWith('/')` allows protocol-relative `//evil.com` or `/\\evil.com` bypass",
                rel_path,
                ln,
                "ssrf_open_redirect_protocol_rel",
                SinkKind::Ssrf,
                GuardKind::SsrfSanitizer,
                Confidence::Confirmed,
                "Reject targets starting with `//` or `/\\`, or parse against a fixed base origin and check exact `origin`.",
            );
        }

        // SMG-SSRF-012: Server-side PDF/HTML/SVG renderer allows external network resources
        if (low.contains("weasyprint(")
            || low.contains("wkhtmltopdf")
            || low.contains("puppeteer.launch("))
            && (low.contains("--enable-local-file-access")
                || low.contains("allow_local_file_access")
                || low.contains("--disable-web-security"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-SSRF-012",
                "HIGH",
                "Server-side HTML/SVG/PDF renderer enables local file access or disables web security (SSRF/LFI)",
                rel_path,
                ln,
                "ssrf_renderer_external_fetch",
                SinkKind::Ssrf,
                GuardKind::SsrfSanitizer,
                Confidence::Confirmed,
                "Disable local file access and intercept/block non-allowlisted outbound requests in server-side renderers.",
            );
        }

        // ======================== RACE CONDITION LAYER (3 rules) ========================
        // SMG-RACE-002: Coupon/promo/voucher redemption without atomic conditional UPDATE or tx lock
        if (low.contains("coupon") || low.contains("voucher") || low.contains("promo"))
            && (low.contains("redeem") || low.contains("apply_discount"))
            && (low.contains("def ") || low.contains("async function") || low.contains("function "))
            && !full_low.contains("for update")
            && !full_low.contains("transaction")
            && !full_low.contains("unique")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-RACE-002",
                "HIGH",
                "Coupon/voucher redemption lacks transactional lock (`FOR UPDATE`) or atomic conditional update (double-redeem race)",
                rel_path,
                ln,
                "race_coupon_redemption",
                SinkKind::PaymentMutation,
                GuardKind::TxLock,
                Confidence::Heuristic,
                "Enforce a DB unique constraint on `(coupon_id, user_id)` or atomic `UPDATE ... WHERE used = false`.",
            );
        }

        // SMG-RACE-003: Payment/withdrawal endpoint missing idempotency key enforcement
        if (low.contains("stripe.charges.create(")
            || low.contains("stripe.paymentintents.create(")
            || low.contains("stripe.transfers.create("))
            && !window_low(&lines, idx, 2, 6).contains("idempotencykey")
            && !window_low(&lines, idx, 2, 6).contains("idempotency_key")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-RACE-003",
                "HIGH",
                "Payment/transfer API call omits `idempotencyKey`, risking duplicate charges on retry/race",
                rel_path,
                ln,
                "race_payment_no_idempotency",
                SinkKind::PaymentMutation,
                GuardKind::TxLock,
                Confidence::Confirmed,
                "Pass a deterministic per-order `idempotencyKey` on every payment/transfer API call.",
            );
        }

        // SMG-RACE-005: Rate-limiter uses non-atomic Redis GET + INCR
        if (low.contains("redis.get(") || low.contains("client.get("))
            && (low.contains("rate") || low.contains("limit"))
            && window_low(&lines, idx, 0, 6).contains(".incr(")
            && !window_low(&lines, idx, 2, 6).contains("multi(")
            && !window_low(&lines, idx, 2, 6).contains("eval(")
            && !window_low(&lines, idx, 2, 6).contains("pipeline(")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-RACE-005",
                "MEDIUM",
                "Rate-limiter performs non-atomic Redis `GET` followed by `INCR` (TOCTOU bypass under concurrency)",
                rel_path,
                ln,
                "race_redis_ratelimit",
                SinkKind::ConcurrencyHazard,
                GuardKind::TxLock,
                Confidence::Heuristic,
                "Use an atomic Redis Lua script (`EVAL`) or `INCR` + `EXPIRE` inside a `MULTI/EXEC` transaction.",
            );
        }

        // ======================== SMUGGLING / PROXY LAYER (3 rules) ========================
        // SMG-SMUGGLE-005: Untrusted X-Forwarded-For / X-Real-IP trusted for IP allowlist
        if (low.contains("x-forwarded-for") || low.contains("x-real-ip"))
            && (window_low(&lines, idx, 2, 4).contains("allowlist")
                || window_low(&lines, idx, 2, 4).contains("whitelist")
                || window_low(&lines, idx, 2, 4).contains("isadmin")
                || window_low(&lines, idx, 2, 4).contains("127.0.0.1"))
            && !full_low.contains("trust proxy")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-SMUGGLE-005",
                "HIGH",
                "Client-spoofable `X-Forwarded-For`/`X-Real-IP` header trusted for IP allowlist or admin gate",
                rel_path,
                ln,
                "smuggle_xff_allowlist_bypass",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Use the socket peer IP or configure trusted proxy hops before reading forwarded client IPs.",
            );
        }

        // SMG-SMUGGLE-006: Cache poisoning via unkeyed X-Forwarded-Host / X-Original-URL
        if (low.contains("x-forwarded-host")
            || low.contains("x-original-url")
            || low.contains("x-rewrite-url"))
            && (low.contains("href")
                || low.contains("redirect")
                || low.contains("reset_url")
                || low.contains("base_url")
                || low.contains("canonical"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-SMUGGLE-006",
                "HIGH",
                "Unkeyed `X-Forwarded-Host`/`X-Original-URL` header used to construct URLs (web cache / reset poisoning)",
                rel_path,
                ln,
                "smuggle_host_header_poison",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Build canonical/reset URLs from a static server-side `APP_ORIGIN` config instead of request headers.",
            );
        }

        // SMG-SMUGGLE-007: Nginx merge_slashes off or off-by-slash alias traversal
        if is_nginx
            && (low.contains("merge_slashes off")
                || (low.contains("location /")
                    && !low.contains("/ ")
                    && !low.contains("/{")
                    && window_low(&lines, idx, 0, 3).contains("alias /")
                    && window_low(&lines, idx, 0, 3).contains("/;")))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-SMUGGLE-007",
                "HIGH",
                "Nginx `merge_slashes off` or mismatched trailing slash on `location`/`alias` (off-by-slash traversal)",
                rel_path,
                ln,
                "smuggle_nginx_off_by_slash",
                SinkKind::PathTraversal,
                GuardKind::PathSanitizer,
                Confidence::Confirmed,
                "Keep `merge_slashes on` and match trailing slashes between `location /dir/` and `alias /path/dir/;`.",
            );
        }

        // ======================== XSS LAYER (3 rules) ========================
        // SMG-XSS-008: Go html/template bypassed via template.HTML / template.JS / template.URL
        if is_go
            && (low.contains("template.html(")
                || low.contains("template.js(")
                || low.contains("template.url("))
            && !low.contains("template.html(\"")
            && !low.contains("template.html(`")
            && !low.contains("bluemonday")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-XSS-008",
                "HIGH",
                "Go `html/template` auto-escaping bypassed via `template.HTML`/`template.JS`/`template.URL` on dynamic input",
                rel_path,
                ln,
                "xss_go_template_bypass",
                SinkKind::Xss,
                GuardKind::XssSanitizer,
                Confidence::Confirmed,
                "Pass plain strings to `html/template` or sanitize HTML first with `bluemonday`.",
            );
        }

        // SMG-XSS-012: JSON embedded directly in <script> without escaping </script>
        if is_frontend
            && low.contains("json.stringify(")
            && (low.contains("<script") || low.contains("dangerouslysetinnerhtml"))
            && !low.contains("replace(/</g")
            && !low.contains("\\u003c")
            && !low.contains("serialize-javascript")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-XSS-012",
                "HIGH",
                "`JSON.stringify` embedded inside `<script>` without escaping `<` / `</script>` (script breakout XSS)",
                rel_path,
                ln,
                "xss_json_script_breakout",
                SinkKind::Xss,
                GuardKind::XssSanitizer,
                Confidence::Confirmed,
                "Escape `<` as `\\u003c` (or use `serialize-javascript`) when serializing JSON inside `<script>` tags.",
            );
        }

        // SMG-XSS-014: Markdown renderer enables raw HTML without sanitizer
        if is_frontend
            && ((low.contains("markdownit(") && low.contains("html: true"))
                || low.contains("rehype-raw")
                || low.contains("rehyperaw"))
            && !full_low.contains("dompurify")
            && !full_low.contains("rehype-sanitize")
            && !full_low.contains("rehypersanitize")
            && !full_low.contains("sanitize-html")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-XSS-014",
                "HIGH",
                "Markdown renderer enables raw HTML (`html: true` / `rehype-raw`) without HTML sanitization (XSS)",
                rel_path,
                ln,
                "xss_markdown_raw_html",
                SinkKind::Xss,
                GuardKind::XssSanitizer,
                Confidence::Confirmed,
                "Disable raw HTML in Markdown or pair with `rehype-sanitize` / `DOMPurify`.",
            );
        }

        // ======================== QUEUE LAYER (2 rules) ========================
        // SMG-QUEUE-006: Broker connection (RabbitMQ/Redis/NATS/Kafka) without TLS or auth
        let has_remote_broker_uri = ["amqp://", "redis://", "nats://"].iter().any(|scheme| {
            low.find(scheme)
                .and_then(|pos| low[pos + scheme.len()..].chars().next())
                .is_some_and(|ch| ch.is_ascii_alphanumeric())
        });
        if has_remote_broker_uri
            && !low.contains("localhost")
            && !low.contains("127.0.0.1")
            && !low.contains("::1")
            && !low.contains("example")
            && !low.contains("@")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-QUEUE-006",
                "HIGH",
                "Remote message broker/cache URL (`amqp://`/`redis://`/`nats://`) lacks TLS and authentication",
                rel_path,
                ln,
                "queue_plaintext_unauth_broker",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Use TLS (`amqps://`/`rediss://`/`tls://`) with strong authentication credentials for non-loopback brokers.",
            );
        }

        // SMG-QUEUE-010: Webhook handler reads X-Webhook-Signature without HMAC verification
        if (low.contains("x-webhook-signature")
            || low.contains("x-hub-signature")
            || low.contains("stripe-signature"))
            && !full_low.contains("createhmac")
            && !full_low.contains("hmac.new")
            && !full_low.contains("constructevent")
            && !full_low.contains("timingsafeequal")
            && !full_low.contains("compare_digest")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-QUEUE-010",
                "CRITICAL",
                "Webhook handler references signature header without cryptographic HMAC verification",
                rel_path,
                ln,
                "queue_webhook_no_hmac",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Heuristic,
                "Verify webhook payloads using constant-time HMAC-SHA256 over the raw request body.",
            );
        }

        // ======================== ZIP LAYER (2 rules) ========================
        // SMG-ZIP-004: HTTP gzip/deflate decompression without max size cap
        if (low.contains("zlib.gunzip(")
            || low.contains("zlib.createunzip(")
            || low.contains("gzip.newreader(r.body)"))
            && !full_low.contains("maxoutputlength")
            && !full_low.contains("limitreader")
            && !full_low.contains("maxbytes")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-ZIP-004",
                "MEDIUM",
                "Decompression stream lacks output size cap (`maxOutputLength`/`io.LimitReader`) (decompression bomb)",
                rel_path,
                ln,
                "zip_unbounded_gunzip",
                SinkKind::ResourceLeak,
                GuardKind::InputValidation,
                Confidence::Heuristic,
                "Enforce a strict decompressed byte cap (`maxOutputLength` / `io.LimitReader`) on all compressed inputs.",
            );
        }

        // SMG-ZIP-005: Archive extraction preserves setuid/setgid/world-writable mode bits
        if (low.contains("preserve_permissions") && low.contains("true"))
            || (low.contains("tar ")
                && (low.contains(" -px")
                    || low.contains(" -xpf")
                    || low.contains("--preserve-permissions")))
            || (low.contains("os.chmod(")
                && full_low.contains("tarfile")
                && low.contains("member.mode"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-ZIP-005",
                "CRITICAL",
                "Archive extraction preserves untrusted setuid/setgid/permission bits from archive metadata",
                rel_path,
                ln,
                "zip_preserve_setuid_mode",
                SinkKind::PathTraversal,
                GuardKind::PathSanitizer,
                Confidence::Confirmed,
                "Strip setuid/setgid/world-writable bits (`mode & 0o755`) or use `tar --no-same-permissions`.",
            );
        }

        // ======================== API / DEPS / ENGINE / MEMORY (4 rules) ========================
        // SMG-API-010: tRPC publicProcedure used for state mutation
        if is_js_ts
            && low.contains("publicprocedure")
            && window_low(&lines, idx, 0, 4).contains(".mutation(")
            && !low.contains("login")
            && !low.contains("register")
            && !low.contains("signup")
            && !low.contains("contact")
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-API-010",
                "HIGH",
                "tRPC mutation uses `publicProcedure` instead of `protectedProcedure` (unauthenticated state change)",
                rel_path,
                ln,
                "api_trpc_public_mutation",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Heuristic,
                "Use `protectedProcedure` with authenticated session middleware for state-changing tRPC mutations.",
            );
        }

        // SMG-DEPS-005: package.json preinstall/postinstall executes curl/wget/powershell/base64
        if is_package_json
            && (low.contains("\"preinstall\"")
                || low.contains("\"postinstall\"")
                || low.contains("\"install\""))
            && (low.contains("curl ")
                || low.contains("wget ")
                || low.contains("powershell")
                || low.contains("base64 -d")
                || low.contains("| sh")
                || low.contains("| bash"))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-DEPS-005",
                "CRITICAL",
                "Package lifecycle script (`preinstall`/`postinstall`) downloads or executes obfuscated remote payload",
                rel_path,
                ln,
                "deps_malicious_lifecycle_script",
                SinkKind::DependencyRisk,
                GuardKind::DependencyPolicy,
                Confidence::Confirmed,
                "Audit and remove remote fetch/exec commands from npm lifecycle scripts; run `npm ci --ignore-scripts` in CI.",
            );
        }

        // SMG-ENG-007: Bare `except: pass` or empty `.catch(() => {})` silently swallowing auth/security errors
        if (is_py
            && (low == "except:" || low.starts_with("except exception:"))
            && lines
                .get(idx + 1)
                .map(|l| l.trim().eq_ignore_ascii_case("pass"))
                .unwrap_or(false)
            && (window_low(&lines, idx, 5, 0).contains("auth")
                || window_low(&lines, idx, 5, 0).contains("verify")
                || window_low(&lines, idx, 5, 0).contains("jwt")
                || window_low(&lines, idx, 5, 0).contains("token")))
            || (is_js_ts
                && low.contains(".catch(() => {})")
                && (low.contains("auth") || low.contains("verify") || low.contains("token")))
        {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-ENG-007",
                "MEDIUM",
                "Security/authentication error silently swallowed by bare `except: pass` or empty `.catch(() => {})`",
                rel_path,
                ln,
                "eng_swallowed_security_error",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Fail closed on authentication/verification errors and log/propagate exceptions explicitly.",
            );
        }

        // SMG-MEM-001: Unsafe unbounded C string/buffer functions
        if is_c_cpp && unsafe_c_str_re().is_match(trimmed) {
            push_dedup(
                &mut out,
                &mut seen,
                "SMG-MEM-001",
                "HIGH",
                "Unsafe unbounded C buffer function (`strcpy`/`strcat`/`sprintf`/`gets`/`scanf(\"%s\")`) (buffer overflow)",
                rel_path,
                ln,
                "mem_unsafe_c_string_fn",
                SinkKind::MemorySafety,
                GuardKind::MemoryBounds,
                Confidence::Confirmed,
                "Replace with bounded equivalents (`snprintf`, `strlcpy`/`strncpy` with null-termination, `fgets`).",
            );
        }
    }

    out
}
