//! Canonical RULE_CATALOG contract test (`Phase 7 / §6`).
//! Enforces unique IDs, valid severity taxonomy, and complete documentation fields across all rules.

use smg_graph::RULE_CATALOG;
use std::collections::HashSet;

#[test]
fn rule_registry_contract_enforces_complete_unique_metadata() {
    assert!(
        RULE_CATALOG.len() >= 170,
        "RULE_CATALOG must contain >= 170 canonical rules, found {}",
        RULE_CATALOG.len()
    );

    let mut seen = HashSet::with_capacity(RULE_CATALOG.len());
    for doc in RULE_CATALOG {
        assert!(
            seen.insert(doc.rule_id),
            "Duplicate rule_id in RULE_CATALOG: {}",
            doc.rule_id
        );
        assert!(
            doc.rule_id.starts_with("SMG-")
                && doc.rule_id.len() > 4
                && doc
                    .rule_id
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-'),
            "Invalid rule_id format: {}",
            doc.rule_id
        );
        assert!(
            matches!(
                doc.severity,
                "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"
            ),
            "Invalid severity '{}' on {}",
            doc.severity,
            doc.rule_id
        );
        assert!(
            !doc.layer.trim().is_empty(),
            "Empty layer on {}",
            doc.rule_id
        );
        assert!(
            !doc.title.trim().is_empty(),
            "Empty title on {}",
            doc.rule_id
        );
        assert!(
            !doc.description.trim().is_empty(),
            "Empty description on {}",
            doc.rule_id
        );
        assert!(
            !doc.vulnerable_example.trim().is_empty(),
            "Empty vulnerable_example on {}",
            doc.rule_id
        );
        assert!(
            !doc.fixed_example.trim().is_empty(),
            "Empty fixed_example on {}",
            doc.rule_id
        );
        assert!(
            !doc.remediation.trim().is_empty(),
            "Empty remediation on {}",
            doc.rule_id
        );
    }
}
