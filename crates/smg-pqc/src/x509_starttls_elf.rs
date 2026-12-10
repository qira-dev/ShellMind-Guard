//! Phase 30A: Pure-Rust X.509 DER Deep Inspector, STARTTLS Negotiator (SMTP/IMAP/FTP),
//! and ELF Binary Crypto Symbol Scanner.

use smg_graph::{Confidence, GuardKind, LocalStaticFinding, SinkKind};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Summary of an inspected X.509 DER certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerCertAudit {
    pub has_sha1_sig: bool,
    pub has_md5_sig: bool,
    pub has_pqc_ml_dsa: bool,
    pub has_pqc_slh_dsa: bool,
    pub has_san_extension: bool,
    pub has_wildcard_san: bool,
    pub has_ct_sct_extension: bool,
    pub has_ocsp_must_staple: bool,
    pub not_after_year: Option<u32>,
    pub expired: bool,
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Returns the current UTC `(year, month, day)` using Howard Hinnant's civil-from-days formula.
pub fn current_utc_ymd() -> (u32, u32, u32) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let z = (secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year.max(1970) as u32, m as u32, d as u32)
}

fn parse_asn1_time_ymd(tag: u8, val: &[u8]) -> Option<(u32, u32, u32)> {
    if tag == 0x17
        && val.len() == 13
        && val[12] == b'Z'
        && val[..12].iter().all(|b| b.is_ascii_digit())
    {
        let yy = ((val[0] - b'0') as u32) * 10 + ((val[1] - b'0') as u32);
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        let month = ((val[2] - b'0') as u32) * 10 + ((val[3] - b'0') as u32);
        let day = ((val[4] - b'0') as u32) * 10 + ((val[5] - b'0') as u32);
        if (1..=12).contains(&month) && (1..=31).contains(&day) {
            return Some((year, month, day));
        }
    } else if tag == 0x18
        && val.len() == 15
        && val[14] == b'Z'
        && val[..14].iter().all(|b| b.is_ascii_digit())
    {
        let year = std::str::from_utf8(&val[..4]).ok()?.parse::<u32>().ok()?;
        let month = ((val[4] - b'0') as u32) * 10 + ((val[5] - b'0') as u32);
        let day = ((val[6] - b'0') as u32) * 10 + ((val[7] - b'0') as u32);
        if (1..=12).contains(&month) && (1..=31).contains(&day) {
            return Some((year, month, day));
        }
    }
    None
}

struct StructuredX509Fields {
    sig_oids: Vec<Vec<u8>>,
    not_after: Option<(u32, u32, u32)>,
    has_san_extension: bool,
    has_wildcard_san: bool,
    has_ct_sct_extension: bool,
    has_ocsp_must_staple: bool,
}

/// Walks an RFC 5280 ASN.1 DER `Certificate` (`TBSCertificate.signature`, `Validity`,
/// `[3] Extensions`, and outer `signatureAlgorithm`) using `read_der_tlv` so OIDs or
/// timestamps appearing inside Subject/Issuer names, custom extensions, or signature bytes
/// cannot spoof signature algorithms, extensions, or expiry.
fn parse_structured_x509_der(der: &[u8]) -> Option<StructuredX509Fields> {
    const OID_SAN_VAL: &[u8] = &[0x55, 0x1D, 0x11];
    const OID_CT_SCT_VAL: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x04, 0x02];
    const OID_OCSP_MUST_STAPLE_VAL: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18];

    let (0x30, cert_body, _) = crate::x509::read_der_tlv(der)? else {
        return None;
    };
    let (0x30, mut tbs, after_tbs) = crate::x509::read_der_tlv(cert_body)? else {
        return None;
    };

    let mut sig_oids: Vec<Vec<u8>> = Vec::new();
    // Optional outer signatureAlgorithm SEQUENCE
    if let Some((0x30, outer_alg, _)) = crate::x509::read_der_tlv(after_tbs)
        && let Some((0x06, oid_val, _)) = crate::x509::read_der_tlv(outer_alg)
    {
        sig_oids.push(oid_val.to_vec());
    }

    // TBSCertificate:
    //   [0] EXPLICIT version OPTIONAL
    if let Some((0xA0, _, rest)) = crate::x509::read_der_tlv(tbs) {
        tbs = rest;
    }
    //   serialNumber INTEGER (0x02)
    let (0x02, _, tbs) = crate::x509::read_der_tlv(tbs)? else {
        return None;
    };
    //   signature AlgorithmIdentifier SEQUENCE (0x30)
    let (0x30, tbs_sig_alg, tbs) = crate::x509::read_der_tlv(tbs)? else {
        return None;
    };
    if let Some((0x06, oid_val, _)) = crate::x509::read_der_tlv(tbs_sig_alg) {
        sig_oids.push(oid_val.to_vec());
    }
    //   issuer Name SEQUENCE (0x30)
    let (0x30, _, tbs) = crate::x509::read_der_tlv(tbs)? else {
        return None;
    };
    //   validity Validity SEQUENCE (0x30)
    let (0x30, validity_body, tbs) = crate::x509::read_der_tlv(tbs)? else {
        return None;
    };
    let mut not_after = None;
    if let Some((t1, v1, after_nb)) = crate::x509::read_der_tlv(validity_body) {
        if let Some((t2, v2, _)) = crate::x509::read_der_tlv(after_nb) {
            not_after = parse_asn1_time_ymd(t2, v2);
        } else {
            not_after = parse_asn1_time_ymd(t1, v1);
        }
    }
    //   subject Name SEQUENCE (0x30)
    let (0x30, _, tbs) = crate::x509::read_der_tlv(tbs)? else {
        return None;
    };
    //   subjectPublicKeyInfo SEQUENCE (0x30)
    let (0x30, spki_body, mut tbs) = crate::x509::read_der_tlv(tbs)? else {
        return None;
    };
    if let Some((0x30, spki_alg, _)) = crate::x509::read_der_tlv(spki_body)
        && let Some((0x06, oid_val, _)) = crate::x509::read_der_tlv(spki_alg)
    {
        sig_oids.push(oid_val.to_vec());
    }

    //   optional [1], [2], [3] EXPLICIT Extensions (0xA3)
    let mut has_san_extension = false;
    let mut has_wildcard_san = false;
    let mut has_ct_sct_extension = false;
    let mut has_ocsp_must_staple = false;

    while let Some((tag, val, rest)) = crate::x509::read_der_tlv(tbs) {
        tbs = rest;
        if tag == 0xA3
            && let Some((0x30, mut ext_list, _)) = crate::x509::read_der_tlv(val)
        {
            while let Some((0x30, ext_body, next_ext)) = crate::x509::read_der_tlv(ext_list) {
                ext_list = next_ext;
                let Some((0x06, ext_oid, mut ext_rest)) = crate::x509::read_der_tlv(ext_body)
                else {
                    continue;
                };
                if ext_oid == OID_SAN_VAL {
                    has_san_extension = true;
                    if let Some((0x01, _, after_crit)) = crate::x509::read_der_tlv(ext_rest) {
                        ext_rest = after_crit;
                    }
                    if let Some((0x04, octets, _)) = crate::x509::read_der_tlv(ext_rest)
                        && let Some((0x30, mut gen_names, _)) = crate::x509::read_der_tlv(octets)
                    {
                        while let Some((gn_tag, gn_val, gn_next)) =
                            crate::x509::read_der_tlv(gen_names)
                        {
                            if gn_tag == 0x82
                                && !gn_val.is_empty()
                                && gn_val.iter().all(|b| b.is_ascii_graphic())
                                && let Ok(s) = std::str::from_utf8(gn_val)
                                && s.starts_with("*.")
                            {
                                has_wildcard_san = true;
                            }
                            gen_names = gn_next;
                        }
                    }
                } else if ext_oid == OID_CT_SCT_VAL {
                    has_ct_sct_extension = true;
                } else if ext_oid == OID_OCSP_MUST_STAPLE_VAL {
                    has_ocsp_must_staple = true;
                }
            }
        }
    }

    Some(StructuredX509Fields {
        sig_oids,
        not_after,
        has_san_extension,
        has_wildcard_san,
        has_ct_sct_extension,
        has_ocsp_must_staple,
    })
}

/// Inspects a raw ASN.1 DER-encoded X.509 certificate for weak signatures (MD5/SHA-1),
/// NIST PQC signature OIDs (ML-DSA / SLH-DSA), SAN presence/wildcards, and expiry against `current_year`
/// (using exact UTC `(year, month, day)` when `current_year` matches the current UTC year).
pub fn inspect_x509_der(
    rel_path: &str,
    der: &[u8],
    current_year: u32,
) -> (DerCertAudit, Vec<LocalStaticFinding>) {
    let utc_today = current_utc_ymd();
    let ref_ymd = if current_year == utc_today.0 {
        utc_today
    } else {
        (current_year, 1, 1)
    };
    inspect_x509_der_at(rel_path, der, ref_ymd)
}

/// Inspects a raw ASN.1 DER-encoded X.509 certificate against an explicit UTC `(year, month, day)` date.
pub fn inspect_x509_der_at(
    rel_path: &str,
    der: &[u8],
    current_ymd: (u32, u32, u32),
) -> (DerCertAudit, Vec<LocalStaticFinding>) {
    // Standard DER-encoded OID value bytes (without 0x06 tag + length):
    // sha1WithRSAEncryption: 1.2.840.113549.1.1.5
    const OID_SHA1_RSA_VAL: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05];
    // ecdsa-with-SHA1: 1.2.840.10045.4.1
    const OID_SHA1_ECDSA_VAL: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01];
    // md5WithRSAEncryption: 1.2.840.113549.1.1.4
    const OID_MD5_RSA_VAL: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x04];
    // NIST ML-DSA-44/65/87 (17..=19) & SLH-DSA (20..=31): 2.16.840.1.101.3.4.3.*
    const OID_PQC_PREFIX_VAL: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];

    let (
        has_sha1_sig,
        has_md5_sig,
        has_pqc_ml_dsa,
        has_pqc_slh_dsa,
        has_san_extension,
        has_wildcard_san,
        has_ct_sct_extension,
        has_ocsp_must_staple,
        not_after_ymd,
    ) = if let Some(s) = parse_structured_x509_der(der) {
        let sha1 = s
            .sig_oids
            .iter()
            .any(|o| o.as_slice() == OID_SHA1_RSA_VAL || o.as_slice() == OID_SHA1_ECDSA_VAL);
        let md5 = s.sig_oids.iter().any(|o| o.as_slice() == OID_MD5_RSA_VAL);
        let mut ml_dsa = false;
        let mut slh_dsa = false;
        for o in &s.sig_oids {
            if o.len() == OID_PQC_PREFIX_VAL.len() + 1
                && o[..OID_PQC_PREFIX_VAL.len()] == *OID_PQC_PREFIX_VAL
            {
                let last = o[OID_PQC_PREFIX_VAL.len()];
                if (17..=19).contains(&last) {
                    ml_dsa = true;
                } else if (20..=31).contains(&last) {
                    slh_dsa = true;
                }
            }
        }
        (
            sha1,
            md5,
            ml_dsa,
            slh_dsa,
            s.has_san_extension,
            s.has_wildcard_san,
            s.has_ct_sct_extension,
            s.has_ocsp_must_staple,
            s.not_after,
        )
    } else {
        // Fallback for partial/synthetic non-DER fragments that lack a full X.509 Certificate envelope
        const OID_SHA1_RSA: &[u8] = &[
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05,
        ];
        const OID_SHA1_ECDSA: &[u8] = &[0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01];
        const OID_MD5_RSA: &[u8] = &[
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x04,
        ];
        const OID_ML_DSA_PREFIX: &[u8] =
            &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
        const OID_SAN: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x11];
        const OID_CT_SCT: &[u8] = &[
            0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x04, 0x02,
        ];
        const OID_OCSP_MUST_STAPLE: &[u8] =
            &[0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18];

        let sha1 = contains_subslice(der, OID_SHA1_RSA) || contains_subslice(der, OID_SHA1_ECDSA);
        let md5 = contains_subslice(der, OID_MD5_RSA);
        let san = contains_subslice(der, OID_SAN);
        let parsed_san_dns = extract_san_dns_tlv(der);
        let wildcard_san = if let Some(ref dns_entries) = parsed_san_dns {
            dns_entries.iter().any(|s| s.starts_with("*."))
        } else {
            san && contains_subslice(der, b"*.")
        };
        let ct_sct = contains_subslice(der, OID_CT_SCT);
        let ocsp_staple = contains_subslice(der, OID_OCSP_MUST_STAPLE);

        let mut ml_dsa = false;
        let mut slh_dsa = false;
        for w in der.windows(OID_ML_DSA_PREFIX.len() + 1) {
            if &w[..OID_ML_DSA_PREFIX.len()] == OID_ML_DSA_PREFIX {
                let last = w[OID_ML_DSA_PREFIX.len()];
                if (17..=19).contains(&last) {
                    ml_dsa = true;
                } else if (20..=31).contains(&last) {
                    slh_dsa = true;
                }
            }
        }

        let mut dates: Vec<(u32, u32, u32)> = Vec::new();
        let mut i = 0usize;
        while i + 2 < der.len() {
            let tag = der[i];
            let len = der[i + 1] as usize;
            if (tag == 0x17 || tag == 0x18)
                && i + 2 + len <= der.len()
                && let Some(ymd) = parse_asn1_time_ymd(tag, &der[i + 2..i + 2 + len])
            {
                dates.push(ymd);
                i += 2 + len;
                continue;
            }
            i += 1;
        }
        let na = if dates.len() >= 2 {
            Some(dates[1])
        } else {
            dates.first().copied()
        };
        (
            sha1,
            md5,
            ml_dsa,
            slh_dsa,
            san,
            wildcard_san,
            ct_sct,
            ocsp_staple,
            na,
        )
    };

    let not_after_year = not_after_ymd.map(|(y, _, _)| y);
    let expired = not_after_ymd.is_some_and(|ymd| ymd < current_ymd);

    let mut findings = Vec::new();
    if has_md5_sig || has_sha1_sig {
        let alg = if has_md5_sig { "MD5" } else { "SHA-1" };
        findings.push(LocalStaticFinding {
            rule_id: "SMG-X509-WEAK-SIG".into(),
            severity: "CRITICAL".into(),
            title: format!(
                "X.509 DER certificate uses deprecated collision-prone `{alg}` signature algorithm"
            ),
            rel_path: rel_path.to_string(),
            line: 1,
            symbol: alg.into(),
            sink_kind: SinkKind::Misconfiguration,
            missing_guard: GuardKind::ConfigPolicy,
            confidence: Confidence::Proven,
            remediation:
                "Re-issue the certificate with SHA-256/SHA-384 ECDSA or NIST PQC ML-DSA-65/87."
                    .into(),
        });
    }
    if expired {
        let (ny, nm, nd) = not_after_ymd.unwrap_or((0, 0, 0));
        let (cy, cm, cd) = current_ymd;
        findings.push(LocalStaticFinding {
            rule_id: "SMG-X509-EXPIRED".into(),
            severity: "HIGH".into(),
            title: format!(
                "X.509 DER certificate expired (notAfter {ny:04}-{nm:02}-{nd:02} < {cy:04}-{cm:02}-{cd:02})"
            ),
            rel_path: rel_path.to_string(),
            line: 1,
            symbol: "notAfter".into(),
            sink_kind: SinkKind::Misconfiguration,
            missing_guard: GuardKind::ConfigPolicy,
            confidence: Confidence::Proven,
            remediation: "Rotate the expired X.509 certificate and enable automated ACME/PKI renewal.".into(),
        });
    }
    let is_ca_cert = crate::x509::parse_x509_der(rel_path, 0, der).is_some_and(|c| c.is_ca);
    if !has_san_extension && !is_ca_cert {
        findings.push(LocalStaticFinding {
            rule_id: "SMG-X509-NO-SAN".into(),
            severity: "MEDIUM".into(),
            title: "X.509 DER certificate omits Subject Alternative Name (SAN) extension (RFC 6125 violation)".into(),
            rel_path: rel_path.to_string(),
            line: 1,
            symbol: "SAN".into(),
            sink_kind: SinkKind::Misconfiguration,
            missing_guard: GuardKind::ConfigPolicy,
            confidence: Confidence::Confirmed,
            remediation: "Include explicit DNS/IP Subject Alternative Name (OID 2.5.29.17) entries instead of relying on CN.".into(),
        });
    }

    let audit = DerCertAudit {
        has_sha1_sig,
        has_md5_sig,
        has_pqc_ml_dsa,
        has_pqc_slh_dsa,
        has_san_extension,
        has_wildcard_san,
        has_ct_sct_extension,
        has_ocsp_must_staple,
        not_after_year,
        expired,
    };
    (audit, findings)
}

/// Parses RFC 5280 SAN extension (`OID 2.5.29.17`) via proper ASN.1 DER TLVs:
/// `OID_SAN`, optional `critical BOOLEAN (0x01)`, `extnValue OCTET STRING (0x04)`,
/// `GeneralNames SEQUENCE (0x30)`, returning only `[2] dNSName (0x82)` entries inside it.
fn extract_san_dns_tlv(der: &[u8]) -> Option<Vec<String>> {
    const OID_SAN: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x11];
    let pos = der.windows(OID_SAN.len()).position(|w| w == OID_SAN)?;
    let mut rest = &der[pos + OID_SAN.len()..];
    // Optional `critical BOOLEAN`
    if let Some((0x01, _, after_crit)) = crate::x509::read_der_tlv(rest) {
        rest = after_crit;
    }
    // `extnValue OCTET STRING`
    let (0x04, octets, _) = crate::x509::read_der_tlv(rest)? else {
        return None;
    };
    // `GeneralNames SEQUENCE`
    let (0x30, mut gen_names, _) = crate::x509::read_der_tlv(octets)? else {
        return None;
    };
    let mut sans = Vec::new();
    while let Some((tag, val, next)) = crate::x509::read_der_tlv(gen_names) {
        if tag == 0x82
            && !val.is_empty()
            && val.iter().all(|b| b.is_ascii_graphic())
            && let Ok(s) = std::str::from_utf8(val)
        {
            sans.push(s.to_string());
        }
        gen_names = next;
    }
    Some(sans)
}

/// Extracts the Subject CN and all dNSName SAN entries from a DER certificate
/// (`ssl:` template matching needs the actual values, not just presence).
/// Prefers strict ASN.1 DER TLV traversal for the SAN extension so unrelated
/// extensions or signature bytes (`0x82`) are never misread as dNSNames.
pub fn extract_cn_and_san_dns(der: &[u8]) -> (Option<String>, Vec<String>) {
    // Common Name: 2.5.4.3 encoded as `06 03 55 04 03`.
    const OID_CN: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
    let mut cn = None;
    if let Some(pos) = der.windows(OID_CN.len()).rposition(|w| w == OID_CN) {
        let rest = &der[pos + OID_CN.len()..];
        if let Some((tag, val, _)) = crate::x509::read_der_tlv(rest)
            && matches!(tag, 0x0C | 0x13 | 0x16)
            && !val.is_empty()
            && let Ok(s) = std::str::from_utf8(val)
        {
            cn = Some(s.to_string());
        }
    }

    // Subject Alternative Name: prefer strict ASN.1 DER TLV parse first.
    if let Some(sans) = extract_san_dns_tlv(der) {
        return (cn, sans);
    }

    // Fallback for partial/synthetic non-DER byte fragments in unit harnesses.
    const OID_SAN: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x11];
    let mut sans = Vec::new();
    if let Some(pos) = der.windows(OID_SAN.len()).position(|w| w == OID_SAN) {
        let start = pos + OID_SAN.len();
        let bound = (start + 4096).min(der.len());
        let mut i = start;
        while i + 2 <= bound {
            if der[i] == 0x82 {
                let len = der[i + 1] as usize;
                if len > 0
                    && i + 2 + len <= bound
                    && der[i + 2..i + 2 + len].iter().all(|b| b.is_ascii_graphic())
                {
                    if let Ok(s) = std::str::from_utf8(&der[i + 2..i + 2 + len])
                        && !s.is_empty()
                    {
                        sans.push(s.to_string());
                    }
                    i += 2 + len;
                    continue;
                }
            }
            i += 1;
        }
    }
    (cn, sans)
}

/// STARTTLS application protocol selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartTlsProtocol {
    Smtp,
    Imap,
    Ftp,
}

const MAX_STARTTLS_LINE_BYTES: usize = 8192;

/// Reads a single `\n`-terminated plaintext protocol line directly from `stream` without
/// `BufReader` lookahead over-reading (so zero subsequent TLS handshake bytes are ever lost),
/// strictly bounded by `MAX_STARTTLS_LINE_BYTES` and a total handshake `deadline`.
fn read_line_bounded(stream: &mut TcpStream, deadline: Instant) -> std::io::Result<String> {
    let mut buf = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "STARTTLS handshake deadline exceeded",
            ));
        };
        stream.set_read_timeout(Some(remaining.max(Duration::from_millis(1))))?;
        match stream.read(&mut byte)? {
            0 => break,
            _ => {
                buf.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
                if buf.len() >= MAX_STARTTLS_LINE_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "STARTTLS banner line exceeded 8 KiB cap",
                    ));
                }
            }
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Drains a possibly multi-line SMTP/FTP reply with status code `code` (e.g. `"220"`),
/// returning `true` if the final non-continuation line begins with `"{code} "` or equals `code`.
fn read_multiline_reply(
    stream: &mut TcpStream,
    code: &str,
    deadline: Instant,
) -> std::io::Result<bool> {
    let cont_prefix = format!("{code}-");
    let final_prefix = format!("{code} ");
    for _ in 0..32 {
        let line = read_line_bounded(stream, deadline)?;
        if line.is_empty() {
            return Ok(false);
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.starts_with(&final_prefix) || trimmed == code {
            return Ok(true);
        }
        if !trimmed.starts_with(&cont_prefix) {
            return Ok(false);
        }
    }
    Ok(false)
}

/// Performs a pure-Rust plaintext STARTTLS upgrade handshake on an open `TcpStream`
/// so a subsequent TLS handshake can audit SMTP (25/587), IMAP (143), or FTP (21).
pub fn negotiate_starttls(
    stream: &mut TcpStream,
    proto: StartTlsProtocol,
    timeout: Duration,
) -> std::io::Result<bool> {
    let deadline = Instant::now() + timeout;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    match proto {
        StartTlsProtocol::Smtp => {
            // Drain single- or multi-line 220 banner
            if !read_multiline_reply(stream, "220", deadline)? {
                return Ok(false);
            }
            stream.write_all(b"EHLO smg-tls-audit.local\r\n")?;
            stream.flush()?;
            // Drain multi-line 250- responses until 250<space>
            let mut supports_starttls = false;
            for _ in 0..32 {
                let line = read_line_bounded(stream, deadline)?;
                if line.is_empty() {
                    break;
                }
                if line.to_ascii_uppercase().contains("STARTTLS") {
                    supports_starttls = true;
                }
                if line.starts_with("250 ") || line.trim_end_matches(['\r', '\n']) == "250" {
                    break;
                }
            }
            if !supports_starttls {
                return Ok(false);
            }
            stream.write_all(b"STARTTLS\r\n")?;
            stream.flush()?;
            read_multiline_reply(stream, "220", deadline)
        }
        StartTlsProtocol::Imap => {
            let banner = read_line_bounded(stream, deadline)?;
            if !banner.starts_with("* OK") {
                return Ok(false);
            }
            stream.write_all(b"a001 STARTTLS\r\n")?;
            stream.flush()?;
            for _ in 0..16 {
                let resp = read_line_bounded(stream, deadline)?;
                if resp.is_empty() {
                    return Ok(false);
                }
                let up = resp.to_ascii_uppercase();
                if up.starts_with("A001 OK") {
                    return Ok(true);
                }
                if up.starts_with("A001 NO") || up.starts_with("A001 BAD") {
                    return Ok(false);
                }
            }
            Ok(false)
        }
        StartTlsProtocol::Ftp => {
            if !read_multiline_reply(stream, "220", deadline)? {
                return Ok(false);
            }
            stream.write_all(b"AUTH TLS\r\n")?;
            stream.flush()?;
            read_multiline_reply(stream, "234", deadline)
        }
    }
}

/// Summary of crypto symbols discovered inside a compiled ELF binary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ElfCryptoAudit {
    pub is_elf: bool,
    pub broken_symbols: Vec<String>,
    pub quantum_vulnerable_symbols: Vec<String>,
    pub pqc_symbols: Vec<String>,
}

const ELF_BROKEN_SYMS: &[&str] = &[
    "EVP_md5",
    "MD5_Init",
    "EVP_sha1",
    "SHA1_Init",
    "DES_ecb_encrypt",
    "RC4_set_key",
    "EVP_rc4",
];
const ELF_QUANTUM_VULN_SYMS: &[&str] = &[
    "RSA_generate_key",
    "RSA_public_encrypt",
    "EC_KEY_new",
    "ECDSA_sign",
    "DH_generate_key",
];
const ELF_PQC_SYMS: &[&str] = &[
    "OQS_KEM_",
    "OQS_SIG_",
    "EVP_PKEY_ML_KEM",
    "EVP_PKEY_ML_DSA",
    "MLKEM768",
    "MLDSA65",
];

fn finalize_elf_findings(rel_path: &str, audit: &ElfCryptoAudit) -> Vec<LocalStaticFinding> {
    let mut findings = Vec::new();
    if !audit.broken_symbols.is_empty() {
        findings.push(LocalStaticFinding {
            rule_id: "SMG-ELF-BROKEN-CRYPTO".into(),
            severity: "HIGH".into(),
            title: format!(
                "ELF binary links broken legacy cryptographic symbols: {}",
                audit.broken_symbols.join(", ")
            ),
            rel_path: rel_path.to_string(),
            line: 1,
            symbol: audit.broken_symbols[0].clone(),
            sink_kind: SinkKind::Misconfiguration,
            missing_guard: GuardKind::ConfigPolicy,
            confidence: Confidence::Proven,
            remediation: "Eliminate MD5/SHA-1/DES/RC4 symbol dependencies and migrate to SHA-256/SHA-3 + AES-256-GCM.".into(),
        });
    }
    if !audit.quantum_vulnerable_symbols.is_empty() && audit.pqc_symbols.is_empty() {
        findings.push(LocalStaticFinding {
            rule_id: "SMG-ELF-QUANTUM-VULN".into(),
            severity: "MEDIUM".into(),
            title: format!(
                "ELF binary links quantum-vulnerable asymmetric crypto ({}) without PQC hybrid symbols",
                audit.quantum_vulnerable_symbols.join(", ")
            ),
            rel_path: rel_path.to_string(),
            line: 1,
            symbol: audit.quantum_vulnerable_symbols[0].clone(),
            sink_kind: SinkKind::Misconfiguration,
            missing_guard: GuardKind::ConfigPolicy,
            confidence: Confidence::Confirmed,
            remediation: "Adopt hybrid PQC KEM/signatures (ML-KEM-768 / ML-DSA-65) to mitigate Harvest-Now-Decrypt-Later exposure.".into(),
        });
    }
    findings
}

fn scan_elf_chunk_into_audit(chunk: &[u8], audit: &mut ElfCryptoAudit) {
    for sym in ELF_BROKEN_SYMS {
        if !audit.broken_symbols.iter().any(|s| s == sym)
            && contains_subslice(chunk, sym.as_bytes())
        {
            audit.broken_symbols.push((*sym).to_string());
        }
    }
    for sym in ELF_QUANTUM_VULN_SYMS {
        if !audit.quantum_vulnerable_symbols.iter().any(|s| s == sym)
            && contains_subslice(chunk, sym.as_bytes())
        {
            audit.quantum_vulnerable_symbols.push((*sym).to_string());
        }
    }
    for sym in ELF_PQC_SYMS {
        if !audit.pqc_symbols.iter().any(|s| s == sym) && contains_subslice(chunk, sym.as_bytes()) {
            audit.pqc_symbols.push((*sym).to_string());
        }
    }
}

/// Streams an ELF (`\x7fELF`) binary in bounded 64 KiB overlapping chunks (up to `max_bytes`)
/// so symbol tables located near EOF (well past 512 KiB) are discovered without unbounded RAM.
pub fn scan_elf_crypto_symbols_reader<R: Read>(
    rel_path: &str,
    reader: &mut R,
    max_bytes: u64,
) -> std::io::Result<(ElfCryptoAudit, Vec<LocalStaticFinding>)> {
    const CHUNK_SIZE: usize = 64 * 1024;
    const OVERLAP: usize = 64;
    let mut header = [0u8; 16];
    let mut header_read = 0usize;
    while header_read < header.len() {
        let n = reader.read(&mut header[header_read..])?;
        if n == 0 {
            break;
        }
        header_read += n;
    }
    if header_read < 16 || &header[0..4] != b"\x7fELF" {
        return Ok((ElfCryptoAudit::default(), Vec::new()));
    }

    let mut audit = ElfCryptoAudit {
        is_elf: true,
        ..Default::default()
    };
    let mut total_read = header_read as u64;
    let mut buf = vec![0u8; OVERLAP + CHUNK_SIZE];
    let mut carry = 0usize;

    while total_read < max_bytes {
        let to_read = (max_bytes - total_read).min(CHUNK_SIZE as u64) as usize;
        let n = reader.read(&mut buf[carry..carry + to_read])?;
        if n == 0 {
            break;
        }
        total_read += n as u64;
        let valid_len = carry + n;
        scan_elf_chunk_into_audit(&buf[..valid_len], &mut audit);
        let keep = valid_len.min(OVERLAP);
        buf.copy_within(valid_len - keep..valid_len, 0);
        carry = keep;
    }

    let findings = finalize_elf_findings(rel_path, &audit);
    Ok((audit, findings))
}

/// Scans an ELF (`\x7fELF`) binary's symbol/string sections for broken legacy crypto
/// (MD5/SHA-1/DES/RC4), quantum-vulnerable public-key crypto (RSA/ECDSA/DH), and PQC readiness.
pub fn scan_elf_crypto_symbols(
    rel_path: &str,
    bytes: &[u8],
) -> (ElfCryptoAudit, Vec<LocalStaticFinding>) {
    if bytes.len() < 16 || &bytes[0..4] != b"\x7fELF" {
        return (ElfCryptoAudit::default(), Vec::new());
    }
    let mut audit = ElfCryptoAudit {
        is_elf: true,
        ..Default::default()
    };
    scan_elf_chunk_into_audit(bytes, &mut audit);
    let findings = finalize_elf_findings(rel_path, &audit);
    (audit, findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspects_x509_der_sha1_expiry_no_san_and_pqc_ml_dsa() {
        // Synthetic DER payload with SHA-1 RSA OID + expired UTCTime (2020 -> 2022) + no SAN
        let mut expired_sha1 = Vec::new();
        expired_sha1.extend_from_slice(&[0x30, 0x40]);
        expired_sha1.extend_from_slice(&[
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05,
        ]);
        expired_sha1.extend_from_slice(&[0x17, 0x0D]);
        expired_sha1.extend_from_slice(b"200101000000Z");
        expired_sha1.extend_from_slice(&[0x17, 0x0D]);
        expired_sha1.extend_from_slice(b"220101000000Z");

        let (audit, findings) = inspect_x509_der("certs/legacy.der", &expired_sha1, 2026);
        assert!(audit.has_sha1_sig);
        assert!(audit.expired);
        assert!(!audit.has_san_extension);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"SMG-X509-WEAK-SIG"));
        assert!(ids.contains(&"SMG-X509-EXPIRED"));
        assert!(ids.contains(&"SMG-X509-NO-SAN"));

        // Hardened PQC ML-DSA-65 cert with SAN and future validity (2025 -> 2030)
        let mut pqc_cert = Vec::new();
        pqc_cert.extend_from_slice(&[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 18,
        ]);
        pqc_cert.extend_from_slice(&[0x06, 0x03, 0x55, 0x1D, 0x11]);
        pqc_cert.extend_from_slice(&[0x17, 0x0D]);
        pqc_cert.extend_from_slice(b"250101000000Z");
        pqc_cert.extend_from_slice(&[0x17, 0x0D]);
        pqc_cert.extend_from_slice(b"300101000000Z");

        let (pqc_audit, pqc_findings) = inspect_x509_der("certs/pqc.der", &pqc_cert, 2026);
        assert!(pqc_audit.has_pqc_ml_dsa);
        assert!(pqc_audit.has_san_extension);
        assert!(!pqc_audit.expired);
        assert!(pqc_findings.is_empty(), "{pqc_findings:?}");
    }

    #[test]
    fn scans_elf_binary_crypto_symbols() {
        let mut elf = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec();
        elf.extend_from_slice(b"\0EVP_md5\0RSA_generate_key\0");
        let (audit, findings) = scan_elf_crypto_symbols("bin/legacy_daemon", &elf);
        assert!(audit.is_elf);
        assert_eq!(audit.broken_symbols, vec!["EVP_md5"]);
        assert_eq!(audit.quantum_vulnerable_symbols, vec!["RSA_generate_key"]);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"SMG-ELF-BROKEN-CRYPTO"));
        assert!(ids.contains(&"SMG-ELF-QUANTUM-VULN"));
    }

    #[test]
    fn extracts_subject_cn_and_dns_sans() {
        // Synthetic DER: Issuer CN (first OID occurrence) then Subject CN
        // (last occurrence — the subject follows the issuer), then the SAN
        // extension with two dNSName TLVs.
        let mut der = Vec::new();
        der.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03]);
        der.extend_from_slice(&[0x0C, 0x0C]);
        der.extend_from_slice(b"Issuer CA CN");
        der.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03]);
        der.extend_from_slice(&[0x0C, 0x10]);
        der.extend_from_slice(b"lab.example.test");
        der.extend_from_slice(&[0x06, 0x03, 0x55, 0x1D, 0x11, 0x04]);
        der.extend_from_slice(&[0x82, 0x03]);
        der.extend_from_slice(b"abc");
        der.extend_from_slice(&[0x82, 0x0A]);
        der.extend_from_slice(b"wild.trace");
        let (cn, sans) = extract_cn_and_san_dns(&der);
        assert_eq!(cn.as_deref(), Some("lab.example.test"));
        assert_eq!(sans, vec!["abc".to_string(), "wild.trace".to_string()]);

        // No CN/SAN present → empty results, not a panic.
        let (cn, sans) = extract_cn_and_san_dns(b"\x30\x00");
        assert!(cn.is_none());
        assert!(sans.is_empty());

        // Proper ASN.1 DER SAN extension must isolate SAN entries from unrelated `*.` in CN
        // and from trailing `0x82` bytes in signature data.
        let mut real_der = Vec::new();
        // Subject CN containing `*.unrelated.cn`
        real_der.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0E]);
        real_der.extend_from_slice(b"*.unrelated.cn");
        // Valid SAN ext: OID 2.5.29.17 + OCTET STRING { SEQUENCE { [2] "api.example.com" } }
        let dns = b"api.example.com";
        let mut seq = vec![0x30, (dns.len() + 2) as u8, 0x82, dns.len() as u8];
        seq.extend_from_slice(dns);
        real_der.extend_from_slice(&[0x06, 0x03, 0x55, 0x1D, 0x11, 0x04, seq.len() as u8]);
        real_der.extend_from_slice(&seq);
        // Trailing signature bytes mimicking `0x82 0x04 "fake"`
        real_der.extend_from_slice(&[0x82, 0x04, b'f', b'a', b'k', b'e']);

        let (cn2, sans2) = extract_cn_and_san_dns(&real_der);
        assert_eq!(cn2.as_deref(), Some("*.unrelated.cn"));
        assert_eq!(sans2, vec!["api.example.com".to_string()]);
        let (audit2, _) = inspect_x509_der("certs/real.der", &real_der, 2026);
        assert!(audit2.has_san_extension);
        assert!(
            !audit2.has_wildcard_san,
            "`*.` in Subject CN must not cause wildcard SAN FP"
        );
    }

    #[test]
    fn streams_large_elf_beyond_512kib_to_detect_tail_crypto_symbols() {
        let mut big_elf = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec();
        big_elf.resize(600 * 1024, 0u8);
        big_elf.extend_from_slice(b"\0EVP_md5\0RSA_generate_key\0");
        let mut cursor = std::io::Cursor::new(&big_elf);
        let (audit, hits) =
            scan_elf_crypto_symbols_reader("bin/large.elf", &mut cursor, 4 * 1024 * 1024)
                .expect("stream scan ok");
        assert!(audit.is_elf);
        assert_eq!(audit.broken_symbols, vec!["EVP_md5"]);
        assert_eq!(audit.quantum_vulnerable_symbols, vec!["RSA_generate_key"]);
        assert_eq!(hits.len(), 2);
    }

    #[test]
    fn f5b04_structured_x509_and_full_ymd_expiry() {
        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 128 {
                out.push(body.len() as u8);
            } else {
                out.push(0x81);
                out.push(body.len() as u8);
            }
            out.extend_from_slice(body);
            out
        }
        // Build a valid minimal X.509 v3 DER certificate:
        // - signature = sha256WithRSAEncryption (1.2.840.113549.1.1.11)
        // - validity = 250101000000Z .. 260101000000Z (expired in Jan 2026)
        // - subject embeds decoy SHA-1 OID bytes (06 09 2A 86 48 86 F7 0D 01 01 05)
        // - extensions: SAN = api.example.com + decoy custom ext with 2035 UTCTime
        let sha256_alg = tlv(
            0x30,
            &[
                0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
            ],
        );
        let version = tlv(0xA0, &tlv(0x02, &[0x02]));
        let serial = tlv(0x02, &[0x01]);
        let issuer = tlv(0x30, &[]);
        let mut validity_inner = tlv(0x17, b"250101000000Z");
        validity_inner.extend_from_slice(&tlv(0x17, b"260101000000Z"));
        let validity = tlv(0x30, &validity_inner);
        // Subject Name containing decoy SHA-1 RSA OID bytes inside an OCTET/UTF8 string
        let decoy_sha1 = [
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05,
        ];
        let subject = tlv(0x30, &tlv(0x04, &decoy_sha1));
        let spki = tlv(0x30, &sha256_alg);
        let san_gen_names = tlv(0x30, &tlv(0x82, b"api.example.com"));
        let mut san_ext_inner = vec![0x06, 0x03, 0x55, 0x1D, 0x11];
        san_ext_inner.extend_from_slice(&tlv(0x04, &san_gen_names));
        let san_ext = tlv(0x30, &san_ext_inner);
        let mut decoy_ext_inner = vec![0x06, 0x03, 0x55, 0x1D, 0x25];
        decoy_ext_inner.extend_from_slice(&tlv(0x04, &tlv(0x17, b"350101000000Z")));
        let decoy_ext = tlv(0x30, &decoy_ext_inner);
        let mut exts_seq = san_ext;
        exts_seq.extend_from_slice(&decoy_ext);
        let exts = tlv(0xA3, &tlv(0x30, &exts_seq));

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&version);
        tbs_body.extend_from_slice(&serial);
        tbs_body.extend_from_slice(&sha256_alg);
        tbs_body.extend_from_slice(&issuer);
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&subject);
        tbs_body.extend_from_slice(&spki);
        tbs_body.extend_from_slice(&exts);

        let mut cert_body = tlv(0x30, &tbs_body);
        cert_body.extend_from_slice(&sha256_alg);
        cert_body.extend_from_slice(&tlv(0x03, &[0x00, 0xAB, 0xCD]));
        let der = tlv(0x30, &cert_body);

        let (audit, findings) = inspect_x509_der_at("certs/same_year.der", &der, (2026, 12, 9));
        assert!(
            !audit.has_sha1_sig,
            "decoy SHA-1 OID in Subject must be ignored"
        );
        assert!(audit.has_san_extension);
        assert_eq!(audit.not_after_year, Some(2026));
        assert!(audit.expired, "2026-01-01 must be expired on 2026-12-09");
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"SMG-X509-EXPIRED"));
        assert!(!ids.contains(&"SMG-X509-WEAK-SIG"));
    }
}
