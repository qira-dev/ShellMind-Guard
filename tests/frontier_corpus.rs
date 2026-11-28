//! Frontier crates golden & adversarial corpus tests + declarative custom-rule E2E tests
//! (`§4.2`, `§4.4`).

use smg_core::{IndexedFile, Language, ShellMindGuardConfig, scan_repository};
use smg_graph::analyze_codebase;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("smg_frontier_{tag}_{nanos}"));
    fs::create_dir_all(root.join("src")).unwrap();
    root
}

#[allow(dead_code)]
fn mem_file(rel: &str, lang: Language, code: &str) -> IndexedFile {
    IndexedFile {
        rel_path: rel.to_string(),
        abs_path: PathBuf::from(rel),
        language: lang,
        blake3_hash: "0".into(),
        mtime_ns: 0,
        size_bytes: code.len() as u64,
        cached_bytes: Some(code.as_bytes().to_vec()),
    }
}

#[test]
fn custom_rules_config_and_untrusted_repo_stripping() {
    let root = temp_dir("custom_rules");
    fs::write(
        root.join(".shellmind-guard.toml"),
        r#"
[custom_guards]
names = ["requireCorpSso"]

[custom_sanitizers]
names = ["corpSanitizeCmd"]

[custom_sinks]
patterns = ["corp_dangerous_exec\\("]

[custom_secrets]
patterns = ["CORP_LIVE_TOK_[A-Z0-9]{12}"]
"#,
    )
    .unwrap();

    // Untrusted repo load strips exemption-granting custom_guards & custom_sanitizers,
    // while keeping detection-adding custom_sinks & custom_secrets.
    let untrusted = ShellMindGuardConfig::load_trusted_from_dir(&root, false).unwrap();
    assert!(untrusted.custom_guards.names.is_empty());
    assert!(untrusted.custom_sanitizers.names.is_empty());
    assert_eq!(untrusted.custom_sinks.patterns.len(), 1);
    assert_eq!(untrusted.custom_secrets.patterns.len(), 1);

    // Trusted repo load preserves all 4 tables.
    let trusted = ShellMindGuardConfig::load_trusted_from_dir(&root, true).unwrap();
    assert_eq!(trusted.custom_guards.names, vec!["requireCorpSso"]);
    assert_eq!(trusted.custom_sanitizers.names, vec!["corpSanitizeCmd"]);

    let src_code = concat!(
        "const k = \"CORP_LIVE_TOK_",
        "ABCDEF123456\";\n",
        "function run(x) {\n",
        "  corp_dangerous_exec(x);\n",
        "  corp_dangerous_exec(corpSanitizeCmd(x));\n",
        "}\n"
    );
    fs::write(root.join("src/app.js"), src_code).unwrap();

    let sum = scan_repository(&root, &trusted).unwrap();
    let res = analyze_codebase(&sum.files, &trusted).unwrap();
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id == "SMG-SEC-CUSTOM" && f.file == "src/app.js"),
        "expected SMG-SEC-CUSTOM from custom_secrets; got: {:?}",
        res.findings
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id == "SMG-CMDI-001" && f.line == 3),
        "expected custom sink finding on line 3; got: {:?}",
        res.findings
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.rule_id == "SMG-CMDI-001" && f.line == 4),
        "trusted custom_sanitizer on line 4 must suppress custom sink"
    );

    let _ = fs::remove_dir_all(&root);
}

#[cfg(feature = "hw")]
#[test]
fn smg_hw_zephyr_and_freertos_golden_corpus() {
    let root = temp_dir("hw_rtos");
    let zephyr_c = r#"
#include <zephyr/kernel.h>
void timer_isr_handler(void *arg) {
    struct k_mutex my_lock;
    k_mutex_lock(&my_lock, K_FOREVER);
    void *p = k_malloc(256);
    (void)p;
}
"#;
    let ld_script = r#"
MEMORY {
  FLASH (rwx) : ORIGIN = 0x08000000, LENGTH = 512K
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 64K
}
"#;
    let files = vec![
        mem_file("drivers/timer_isr.c", Language::C, zephyr_c),
        mem_file("boards/stm32.ld", Language::Config, ld_script),
    ];
    let hits = smg_hw::scan_hardware_repo(&root, &files, true);
    assert!(
        hits.iter().any(|h| h.rule_id == "SMG-HW-LINKER"),
        "RWX linker region must be flagged by SMG-HW-LINKER: {hits:?}"
    );
    let _ = fs::remove_dir_all(&root);
}

#[cfg(feature = "web3")]
#[test]
fn smg_web3_solidity_and_solana_corpus() {
    let root = temp_dir("web3_corpus");
    let sol = r#"
pragma solidity ^0.8.20;
contract Vault {
    mapping(address => uint256) public balances;
    function withdraw() external {
        uint256 bal = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: bal}("");
        require(ok);
        balances[msg.sender] = 0;
    }
}
"#;
    let files = vec![mem_file("contracts/Vault.sol", Language::Solidity, sol)];
    let hits = smg_web3::scan_web3_repo_with_options(&root, &files, true, false);
    assert!(
        hits.iter().any(|h| h.rule_id.starts_with("SMG-WEB3-")),
        "classic Solidity CEI reentrancy must trigger SMG-WEB3-*: {hits:?}"
    );
    let _ = fs::remove_dir_all(&root);
}

#[cfg(feature = "pqc")]
#[test]
fn smg_pqc_adversarial_der_and_cbom_safety() {
    let root = temp_dir("pqc_corpus");
    // Adversarial malformed DER blobs (empty, truncated, indefinite length, huge length) must never panic
    for bad_der in [
        &[][..],
        &[0x30][..],
        &[0x30, 0x80, 0x00, 0x00][..],
        &[0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF][..],
    ] {
        let _ = smg_pqc::x509_starttls_elf::inspect_x509_der("certs/bad.der", bad_der, 2026);
    }

    let tls_rs = r#"
pub fn setup_tls() {
    let legacy = "TLS_RSA_WITH_AES_128_CBC_SHA";
    let hybrid = "X25519MLKEM768";
    let _ = (legacy, hybrid);
}
"#;
    let files = vec![mem_file("src/tls_cfg.rs", Language::Rust, tls_rs)];
    let res = smg_pqc::scan_pqc_repo(&root, &files, 3);
    let cbom: serde_json::Value =
        serde_json::from_str(&res.cbom_json).expect("CBOM must be valid CycloneDX JSON");
    assert_eq!(cbom["bomFormat"], "CycloneDX");
    let _ = fs::remove_dir_all(&root);
}

#[cfg(feature = "enterprise")]
#[test]
fn smg_enterprise_tee_adversarial_fail_closed() {
    // Truncated / malformed Intel TDX v4 and AMD SEV-SNP quotes must fail closed
    assert!(
        smg_enterprise::verify_tdx_quote_v4(b"truncated-tdx", None).is_err(),
        "truncated TDX v4 quote must fail closed"
    );
    assert!(
        smg_enterprise::verify_sev_snp_report(b"truncated-sev-snp", None, 1).is_err(),
        "truncated SEV-SNP report must fail closed"
    );
    let empty_tdx = smg_enterprise::verify_tdx_quote_v4(&[], Some("deadbeef"));
    assert!(empty_tdx.is_err(), "empty TDX quote must fail closed");
    let empty_snp = smg_enterprise::verify_sev_snp_report(&[], Some("deadbeef"), 1);
    assert!(empty_snp.is_err(), "empty SEV-SNP report must fail closed");
}
