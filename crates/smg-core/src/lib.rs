pub mod advisories;
pub mod config;
pub mod scanner;
pub mod store;
pub mod theme;
pub mod yaml;

pub use advisories::{
    ADVISORY_STALE_SECS, AdvisoryRecord, AdvisoryStore, advisories_db_stamp,
    default_advisories_db_path, is_advisory_db_stale, parse_osv_value_into_records,
    parse_semver_with_prerelease, version_matches_range,
};
pub use config::{
    AiConfig, STRICT_ONLY_RULES, SandboxConfig, ScanProfile, ShellMindGuardConfig, UiConfig,
    is_strict_only_rule, rule_enabled_in_profile,
};
pub use scanner::{
    IndexedFile, Language, ScanOptions, ScanSummary, has_generated_header, is_generated_file_path,
    is_test_source_path, normalize_rel_path_posix_nfc, scan_repository,
    scan_repository_metadata_signature, scan_repository_with_options, set_include_tests,
    strip_utf8_bom, whitespace_normalized_line_hash,
};
pub use store::{DeltaStats, StateStore, StoredFinding};
pub use theme::{
    ASCII_SYMBOLS, CliTheme, ColorChoice, ColorDepth, EnvSnapshot, HexRoleSpec, RESET_ALL, Role,
    Symbols, ThemeName, UNICODE_BANG_WARN_SYMBOLS, UNICODE_SYMBOLS, sanitize_terminal_inline,
    sanitize_terminal_text, wcag_contrast,
};
