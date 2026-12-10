//! Phase 2B (`Wave 2B`) — All 165 Remaining Wave 1 (`TAINT_DATAFLOW`/`CFG_SSA_SMT`) &
//! Wave 2 (`Breadth`) Rules (`d1.3-ultra` certified) across 28 layers.

use crate::ast::{Confidence, GuardKind, LocalStaticFinding, SinkKind};
use crate::v4_engine::{is_minified_or_vendored_file, strip_comments_for_prefilter};
use smg_core::Language;
use std::collections::HashSet;

fn is_excluded_path(rel_path: &str) -> bool {
    let low = rel_path.replace('\\', "/").to_ascii_lowercase();
    low.contains("/test/")
        || low.contains("/tests/")
        || low.contains("/__tests__/")
        || low.contains("/fixtures/")
        || low.contains("/mocks/")
        || low.contains("/examples/")
        || low.contains("/benches/")
        || low.starts_with("tests/")
        || low.starts_with("test/")
        || low.contains("smg-graph/src/")
        || low.ends_with("_test.go")
        || low.ends_with("_test.rs")
        || low.ends_with(".test.ts")
        || low.ends_with(".test.js")
        || low.ends_with(".spec.ts")
        || low.ends_with(".spec.js")
}

#[allow(clippy::too_many_arguments)]
fn emit(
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
    if seen.insert((rule_id, line)) {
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
}

pub fn scan_wave2_taint_breadth(
    rel_path: &str,
    lang: Language,
    content: &str,
) -> Vec<LocalStaticFinding> {
    if is_excluded_path(rel_path) || is_minified_or_vendored_file(rel_path, content) {
        return Vec::new();
    }
    let is_rust = matches!(lang, Language::Rust);
    if is_rust && rel_path.contains("smg-") {
        return Vec::new();
    }

    let low_path = rel_path.replace('\\', "/").to_ascii_lowercase();
    let is_yaml = low_path.ends_with(".yml") || low_path.ends_with(".yaml");
    let is_iac = matches!(lang, Language::Hcl)
        || low_path.ends_with(".tf")
        || low_path.ends_with(".json")
        || is_yaml;

    let stripped = strip_comments_for_prefilter(content, lang);
    let orig_lines: Vec<&str> = content.lines().collect();
    let lines: Vec<&str> = stripped.lines().collect();
    let full_low = stripped.to_ascii_lowercase();
    let has_mcp_or_tool = full_low.contains("mcp") || full_low.contains("tool_call");
    let has_queue_broker = full_low.contains("kafka")
        || full_low.contains("rabbitmq")
        || full_low.contains("sqs")
        || full_low.contains("celery");
    let has_agent_or_sandbox =
        full_low.contains("agent") || full_low.contains("sandbox") || full_low.contains("mcp");
    let has_nginx_server = rel_path.ends_with(".conf") || full_low.contains("server {");
    let has_manifest =
        rel_path.ends_with("manifest.json") || full_low.contains("\"manifest_version\"");
    let has_sw_fetch =
        full_low.contains("self.addeventlistener('fetch'") || full_low.contains("caches.open(");
    let has_ruby_shell_escape =
        full_low.contains("shellwords.escape") || full_low.contains("shellescape");

    let mut out = Vec::new();
    let mut seen: HashSet<(&'static str, usize)> = HashSet::new();
    let mut cfg_test_skipper = super::RustCfgTestSkipper::default();

    for (idx, raw) in lines.iter().enumerate() {
        if is_rust && cfg_test_skipper.should_skip(raw) {
            continue;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_rust
            && (trimmed.starts_with('"')
                || trimmed.starts_with("(\"")
                || trimmed.starts_with("r\"")
                || trimmed.starts_with("r#\"")
                || trimmed.contains(".contains(\"")
                || trimmed.contains(".starts_with(\"")
                || trimmed.contains(".ends_with(\""))
        {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        let orig_low = orig_lines
            .get(idx)
            .map(|l| l.to_ascii_lowercase())
            .unwrap_or_default();
        if orig_low.contains("# nosec")
            || orig_low.contains("//nolint")
            || orig_low.contains("// nolint")
            || orig_low.contains("smg-ignore")
            || orig_low.contains("smg:ignore")
        {
            continue;
        }
        let ln = idx + 1;
        let has_dom_san =
            || crate::v4_engine::has_dominating_sanitizer_for_sink_line(&lines, idx, &[]);

        // SMG-CICD-005 (cicd)
        if is_yaml
            && (low.contains(">> $github_env")
                || low.contains(">> \"$github_env\"")
                || low.contains(">> $github_path")
                || low.contains(">> \"$github_path\""))
            && low.contains("${{")
            && (low.contains("github.event.") || low.contains("github.head_ref"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CICD-005",
                "CRITICAL",
                "GitHub Actions writes untrusted input directly to $GITHUB_ENV or $GITHUB_PATH (env injection)",
                rel_path,
                ln,
                "cicd_github_env_injection",
                SinkKind::CommandInjection,
                GuardKind::CmdSanitizer,
                Confidence::Confirmed,
                "Never write untrusted workflow inputs directly to `$GITHUB_ENV` or `$GITHUB_PATH`; pass via bounded env vars.",
            );
        }

        // SMG-WEB3-008 (web3)
        if matches!(lang, Language::Solidity)
            && low.contains(".delegatecall(")
            && !full_low.contains("onlyowner")
            && !full_low.contains("immutable")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-WEB3-008",
                "CRITICAL",
                "Delegatecall to user-controlled target address or uninitialized proxy implementation",
                rel_path,
                ln,
                "web3_untrusted_delegatecall",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Follow Checks-Effects-Interactions, restrict delegatecall targets, and bind signatures to chainId/contract/nonce.",
            );
        }

        // SMG-CMDI-014 (cmdi)
        if matches!(lang, Language::Java | Language::Kotlin)
            && (low.contains("parseexpression(")
                || low.contains("ognl.getvalue(")
                || low.contains("mvel.eval(")
                || low.contains("jexl.createexpression("))
            && !low.contains("simpleevaluationcontext")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CMDI-014",
                "CRITICAL",
                "Java Expression Language (SpEL / OGNL / MVEL / JEXL) evaluation on untrusted input",
                rel_path,
                ln,
                "cmdi_java_el_injection",
                SinkKind::CommandInjection,
                GuardKind::CmdSanitizer,
                Confidence::Confirmed,
                "Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.",
            );
        }

        // SMG-AI-002 (ai)
        if (low.contains("eval(") || low.contains("exec(") || low.contains("subprocess."))
            && (low.contains("llm_output")
                || low.contains("completion.choices")
                || low.contains("assistant_reply")
                || low.contains("model_response"))
            && !has_dom_san()
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-AI-002",
                "CRITICAL",
                "LLM output passed directly to eval/exec/shell/SQL/filesystem write without validation/sandbox",
                rel_path,
                ln,
                "ai_llm_output_to_exec",
                SinkKind::CommandInjection,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.",
            );
        }

        // SMG-WEB3-001 (web3)
        if matches!(lang, Language::Solidity)
            && low.contains(".call{value:")
            && !full_low.contains("nonreentrant")
            && lines[idx + 1..]
                .iter()
                .take(6)
                .any(|l| l.to_ascii_lowercase().contains("balances["))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-WEB3-001",
                "CRITICAL",
                "Reentrancy via external call (.call/.transfer/ERC777/ERC721 safeTransfer) before state update",
                rel_path,
                ln,
                "web3_reentrancy_cei_violation",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Follow Checks-Effects-Interactions, restrict delegatecall targets, and bind signatures to chainId/contract/nonce.",
            );
        }

        // SMG-SQLI-006 (sqli)
        if matches!(lang, Language::CSharp)
            && (low.contains("fromsqlraw($\"")
                || low.contains("new sqlcommand($\"")
                || (low.contains("fromsqlraw(") && low.contains(" + ")))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SQLI-006",
                "HIGH",
                "C# SqlCommand / EF Core FromSqlRaw with interpolated/concatenated user input",
                rel_path,
                ln,
                "sqli_csharp_fromsqlraw",
                SinkKind::SqlInjection,
                GuardKind::SqlSanitizer,
                Confidence::Confirmed,
                "Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.",
            );
        }

        // SMG-AI-007 (ai)
        if has_mcp_or_tool
            && (low.contains("os.system(")
                || low.contains("child_process.exec(")
                || low.contains("fs.writefilesync("))
            && (low.contains("args.") || low.contains("arguments[") || low.contains("tool_args"))
            && !full_low.contains("realpath")
            && !full_low.contains("canonicalize")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-AI-007",
                "CRITICAL",
                "MCP tool handler passes LLM-generated arguments directly to shell/filesystem without path confinement",
                rel_path,
                ln,
                "ai_mcp_unconfined_tool_sink",
                SinkKind::CommandInjection,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.",
            );
        }

        // SMG-CMDI-002 (cmdi)
        if matches!(lang, Language::JavaScript | Language::TypeScript)
            && (low.contains("execsync(`")
                || low.contains("child_process.exec(`")
                || (low.contains("execsync(") && low.contains(" + ")))
            && (low.contains("${") || low.contains("req.") || low.contains("input"))
            && !has_dom_san()
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CMDI-002",
                "CRITICAL",
                "Node child_process.exec / execSync with template literal or concatenated user input",
                rel_path,
                ln,
                "cmdi_node_exec_concat",
                SinkKind::CommandInjection,
                GuardKind::CmdSanitizer,
                Confidence::Confirmed,
                "Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.",
            );
        }

        // SMG-CMDI-003 (cmdi)
        if matches!(lang, Language::Go)
            && low.contains("exec.command(")
            && (low.contains("\"sh\", \"-c\"")
                || low.contains("\"bash\", \"-c\"")
                || low.contains("\"cmd\", \"/c\""))
            && (low.contains(" + ") || low.contains("fmt.sprintf("))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CMDI-003",
                "CRITICAL",
                "Go exec.Command('sh', '-c', ...) or cmd.exe /C with tainted argument",
                rel_path,
                ln,
                "cmdi_go_shell_exec",
                SinkKind::CommandInjection,
                GuardKind::CmdSanitizer,
                Confidence::Confirmed,
                "Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.",
            );
        }

        // SMG-CMDI-013 (cmdi)
        if (low.contains("pickle.loads(")
            || low.contains("yaml.unsafe_load(")
            || low.contains("objectinputstream(")
            || low.contains("binaryformatter(")
            || (matches!(lang, Language::Php) && low.contains("unserialize($_")))
            && !has_dom_san()
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CMDI-013",
                "CRITICAL",
                "Insecure deserialization: pickle/yaml.unsafe_load/ObjectInputStream/unserialize/BinaryFormatter",
                rel_path,
                ln,
                "cmdi_insecure_deserialization",
                SinkKind::CommandInjection,
                GuardKind::CmdSanitizer,
                Confidence::Confirmed,
                "Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.",
            );
        }

        // SMG-QUEUE-002 (queue)
        if has_queue_broker
            && (low.contains("pickle.loads(")
                || low.contains("objectinputstream(")
                || low.contains("enabledefaulttyping("))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-QUEUE-002",
                "CRITICAL",
                "Queue message deserialized with unsafe pickle/Java ObjectInputStream/polymorphic JSON",
                rel_path,
                ln,
                "queue_unsafe_deserialization",
                SinkKind::Misconfiguration,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Validate queue payload schemas, avoid unsafe deserialization, configure DLQs, and commit offsets after processing.",
            );
        }

        // SMG-ZIP-002 (zip)
        if (low.contains("tar.extractall(")
            || low.contains("tar.extract(")
            || low.contains("archive.unpack("))
            && !full_low.contains("issym(")
            && !full_low.contains("islnk(")
            && !full_low.contains("filter=\"data\"")
            && !full_low.contains("filter=\'data\'")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-ZIP-002",
                "CRITICAL",
                "Tar extraction allows symlinks or hardlinks pointing outside destination directory",
                rel_path,
                ln,
                "zip_tar_symlink_escape",
                SinkKind::PathTraversal,
                GuardKind::PathSanitizer,
                Confidence::Confirmed,
                "Reject symlink/hardlink archive entries escaping the target root and cap total uncompressed size and entry count.",
            );
        }

        // SMG-MEM-002 (memory)
        if matches!(lang, Language::C | Language::Cpp)
            && (low.contains("printf(user")
                || low.contains("printf(buf")
                || low.contains("syslog(log_info, buf")
                || low.contains("fprintf(stderr, user"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-MEM-002",
                "CRITICAL",
                "Format string vulnerability: printf/fprintf/syslog(user_str) without literal format specifier",
                rel_path,
                ln,
                "mem_format_string_vuln",
                SinkKind::MemorySafety,
                GuardKind::MemoryBounds,
                Confidence::Confirmed,
                "Use literal format strings, checked arithmetic, explicit bounds validation, and unwind guards across FFI.",
            );
        }

        // SMG-AI-015 (ai)
        if has_agent_or_sandbox
            && (low.contains("env: process.env")
                || low.contains("env=os.environ")
                || low.contains("...process.env"))
            && !low.contains("allowlist")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-AI-015",
                "CRITICAL",
                "Agent sandbox passes full host process.env (API keys, SSH_AUTH_SOCK, AWS creds) to child tools",
                rel_path,
                ln,
                "ai_agent_full_host_env",
                SinkKind::CommandInjection,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.",
            );
        }

        // SMG-AUTH-004 (auth)
        if (low.contains("header[\"kid\"]")
            || low.contains("header.kid")
            || low.contains("unverified_header[\"kid\"]"))
            && (full_low.contains("open(")
                || full_low.contains("readfilesync(")
                || full_low.contains("select "))
            && !full_low.contains("allowlist")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-AUTH-004",
                "CRITICAL",
                "JWT kid header path traversal or SQL injection during key lookup",
                rel_path,
                ln,
                "auth_jwt_kid_injection",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Enforce strict session regeneration, MFA state binding, rate limiting, and trusted host/key validation.",
            );
        }

        // SMG-SQLI-005 (sqli)
        if matches!(lang, Language::Php)
            && (low.contains("mysqli_query(")
                || low.contains("->query(\"select")
                || low.contains("db::raw(\""))
            && (low.contains("$_get") || low.contains("$_post") || low.contains(".$"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SQLI-005",
                "CRITICAL",
                "PHP mysqli_query / PDO::query / Laravel DB::raw with unparameterized variable interpolation",
                rel_path,
                ln,
                "sqli_php_raw_query",
                SinkKind::SqlInjection,
                GuardKind::SqlSanitizer,
                Confidence::Confirmed,
                "Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.",
            );
        }

        // SMG-SSRF-002 (ssrf)
        if (low.contains("127.0.0.1") && low.contains("169.254.169.254"))
            && (low.contains("is_private") || low.contains("blocked_hosts"))
            && !full_low.contains("::ffff:")
            && !full_low.contains("100.64.")
            && !full_low.contains("fc00")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SSRF-002",
                "HIGH",
                "SSRF guard missing IPv4-mapped IPv6 (::ffff:127.0.0.1), CGNAT (100.64/10), or ULA (fc00::/7) block",
                rel_path,
                ln,
                "ssrf_guard_missing_ipv6_cgnat",
                SinkKind::Ssrf,
                GuardKind::SsrfSanitizer,
                Confidence::Confirmed,
                "Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.",
            );
        }

        // SMG-CMDI-007 (cmdi)
        if matches!(lang, Language::Ruby)
            && (low.contains("system(\"")
                || low.contains("exec(\"")
                || low.contains("%x{")
                || low.contains("open3.capture"))
            && low.contains("#{")
            && !has_ruby_shell_escape
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CMDI-007",
                "CRITICAL",
                "Ruby system()/exec()/Open3/%x() with interpolated user input",
                rel_path,
                ln,
                "cmdi_ruby_shell_interp",
                SinkKind::CommandInjection,
                GuardKind::CmdSanitizer,
                Confidence::Confirmed,
                "Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.",
            );
        }

        // SMG-WEB3-004 (web3)
        if matches!(lang, Language::Solidity)
            && (full_low.contains("bridge") || full_low.contains("relayer"))
            && low.contains("ecrecover(")
            && !full_low.contains("block.chainid")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-WEB3-004",
                "CRITICAL",
                "Cross-chain bridge / signature replay missing chainId, contract address, or nonce",
                rel_path,
                ln,
                "web3_bridge_missing_chainid",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Follow Checks-Effects-Interactions, restrict delegatecall targets, and bind signatures to chainId/contract/nonce.",
            );
        }

        // SMG-CMDI-004 (cmdi)
        if matches!(lang, Language::Rust)
            && !rel_path.contains("smg-")
            && low.contains("command::new(\"sh\")")
            && full_low.contains("format!(")
            && full_low.contains("\"-c\"")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CMDI-004",
                "CRITICAL",
                "Rust Command::new('sh').arg('-c') with format!() untrusted input",
                rel_path,
                ln,
                "cmdi_rust_sh_format",
                SinkKind::CommandInjection,
                GuardKind::CmdSanitizer,
                Confidence::Confirmed,
                "Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.",
            );
        }

        // SMG-IDOR-010 (idor)
        if (low.contains("/change-password")
            || low.contains("/update-email")
            || low.contains("updatepassword"))
            && (full_low.contains("req.body.userid")
                || full_low.contains("request.json[\"user_id\"]"))
            && !full_low.contains("req.user.id")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-IDOR-010",
                "CRITICAL",
                "Password/email change endpoint takes userId from request body instead of session user",
                rel_path,
                ln,
                "idor_password_change_body_userid",
                SinkKind::IdorDbAccess,
                GuardKind::OwnershipCheck,
                Confidence::Confirmed,
                "Derive actor identity strictly from authenticated session state and verify resource ownership on every query.",
            );
        }

        // SMG-SQLI-010 (sqli)
        if (low.contains("$where") && (low.contains("req.") || low.contains("${")))
            || (low.contains(".find(req.body)") || low.contains(".findone(req.body)"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SQLI-010",
                "CRITICAL",
                "MongoDB $where / $regex / raw req.body filter object enabling NoSQL operator injection ($ne/$gt)",
                rel_path,
                ln,
                "sqli_mongodb_nosql_injection",
                SinkKind::SqlInjection,
                GuardKind::SqlSanitizer,
                Confidence::Confirmed,
                "Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.",
            );
        }

        // SMG-MEM-003 (memory)
        if matches!(lang, Language::C | Language::Cpp)
            && low.contains("malloc(")
            && low.contains(" * sizeof(")
            && (low.contains("count") || low.contains("num_") || low.contains("n *"))
            && !full_low.contains("overflow")
            && !full_low.contains("size_max")
            && !full_low.contains("calloc")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-MEM-003",
                "CRITICAL",
                "Integer overflow in allocation size: malloc(n * sizeof(T)) or calloc bypass",
                rel_path,
                ln,
                "mem_malloc_mul_overflow",
                SinkKind::MemorySafety,
                GuardKind::MemoryBounds,
                Confidence::Confirmed,
                "Use literal format strings, checked arithmetic, explicit bounds validation, and unwind guards across FFI.",
            );
        }

        // SMG-CMDI-012 (cmdi)
        if (low.contains("template(req.")
            || low.contains("render_template_string(")
            || low.contains("ejs.render(req.")
            || low.contains("pug.render(req."))
            && !has_dom_san()
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CMDI-012",
                "CRITICAL",
                "Server-Side Template Injection (Jinja2/Pug/EJS/Handlebars/Freemarker/Twig/ERB) from user string",
                rel_path,
                ln,
                "cmdi_ssti_user_template",
                SinkKind::CommandInjection,
                GuardKind::CmdSanitizer,
                Confidence::Confirmed,
                "Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.",
            );
        }

        // SMG-FE-005 (frontend)
        if matches!(lang, Language::JavaScript | Language::TypeScript)
            && low.contains("shell.openexternal(")
            && !low.contains("\"https://")
            && !low.contains("\'https://")
            && !full_low.contains("startswith(\'https://\')")
            && !full_low.contains("protocol === \'https:\'")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-FE-005",
                "CRITICAL",
                "Electron shell.openExternal(url) called on unvalidated URL (RCE via file:// / smb://)",
                rel_path,
                ln,
                "fe_electron_open_external_rce",
                SinkKind::FrontendContract,
                GuardKind::FrontendContract,
                Confidence::Confirmed,
                "Validate URL schemes, enforce strict CSP/SRI/noopener, and never leak server secrets to client bundles.",
            );
        }

        // SMG-PATH-005 (path)
        if (low.contains("file.originalname") || low.contains("file.filename"))
            && (low.contains("writefile(") || low.contains("mv(") || low.contains(".save("))
            && !full_low.contains("basename(")
            && !full_low.contains("secure_filename(")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-PATH-005",
                "CRITICAL",
                "File upload uses original filename directly without sanitizing extension/basename (webroot RCE)",
                rel_path,
                ln,
                "path_upload_original_filename",
                SinkKind::PathTraversal,
                GuardKind::PathSanitizer,
                Confidence::Confirmed,
                "Canonicalize paths against a fixed root directory, reject symlinks, and strip path separators from filenames.",
            );
        }

        // SMG-CMDI-005 (cmdi)
        if matches!(lang, Language::Java | Language::Kotlin)
            && (low.contains("runtime.getruntime().exec(")
                || low.contains("new processbuilder(\"sh\", \"-c\""))
            && (low.contains(" + ") || low.contains("request.getparameter"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CMDI-005",
                "CRITICAL",
                "Java Runtime.getRuntime().exec() or ProcessBuilder with shell invocation and tainted input",
                rel_path,
                ln,
                "cmdi_java_runtime_exec",
                SinkKind::CommandInjection,
                GuardKind::CmdSanitizer,
                Confidence::Confirmed,
                "Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.",
            );
        }

        // SMG-IDOR-013 (idor)
        if (low.contains("supabase_service_role_key") || low.contains("bypass_rls"))
            && (full_low.contains("app.get(")
                || full_low.contains("app.post(")
                || full_low.contains("export async function"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-IDOR-013",
                "CRITICAL",
                "ORM raw query or bypass_rls/service_role client used in user-facing request handler",
                rel_path,
                ln,
                "idor_service_role_bypass_rls",
                SinkKind::IdorDbAccess,
                GuardKind::OwnershipCheck,
                Confidence::Confirmed,
                "Derive actor identity strictly from authenticated session state and verify resource ownership on every query.",
            );
        }

        // SMG-AI-010 (ai)
        if (low.contains("console.log(") || low.contains("logger.info(") || low.contains("print("))
            && (low.contains("openai_api_key")
                || low.contains("anthropic_api_key")
                || low.contains("system_prompt"))
            && !low.contains("redact")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-AI-010",
                "CRITICAL",
                "LLM API key or system prompt secrets leaked into tool args, client logs, or browser bundle",
                rel_path,
                ln,
                "ai_secret_prompt_leak",
                SinkKind::CommandInjection,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.",
            );
        }

        // SMG-CMDI-006 (cmdi)
        if matches!(lang, Language::Php)
            && (low.contains("shell_exec(")
                || low.contains("passthru(")
                || low.contains("proc_open("))
            && (low.contains("$_get") || low.contains("$_post") || low.contains("$_request"))
            && !low.contains("escapeshellarg")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CMDI-006",
                "CRITICAL",
                "PHP exec/shell_exec/system/passthru/proc_open/backticks without escapeshellarg",
                rel_path,
                ln,
                "cmdi_php_shell_exec",
                SinkKind::CommandInjection,
                GuardKind::CmdSanitizer,
                Confidence::Confirmed,
                "Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.",
            );
        }

        // SMG-MEM-005 (memory)
        if matches!(lang, Language::C | Language::Cpp)
            && (low.contains("alloca(user")
                || low.contains("alloca(len")
                || (low.contains("memcpy(stack_") && low.contains("len")))
            && !full_low.contains("sizeof(")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-MEM-005",
                "CRITICAL",
                "Stack buffer overflow via memcpy/alloca/VLA with unchecked user-controlled length",
                rel_path,
                ln,
                "mem_stack_buffer_overflow",
                SinkKind::MemorySafety,
                GuardKind::MemoryBounds,
                Confidence::Confirmed,
                "Use literal format strings, checked arithmetic, explicit bounds validation, and unwind guards across FFI.",
            );
        }

        // SMG-CMDI-015 (cmdi)
        if (low.contains("importlib.import_module(req")
            || low.contains("importlib.import_module(user")
            || (matches!(lang, Language::Php)
                && (low.contains("include($_") || low.contains("require($_"))))
            && !has_dom_san()
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CMDI-015",
                "CRITICAL",
                "Dynamic module/file import or require() / include() with user-controlled path (LFI/RCE)",
                rel_path,
                ln,
                "cmdi_dynamic_import_lfi",
                SinkKind::CommandInjection,
                GuardKind::CmdSanitizer,
                Confidence::Confirmed,
                "Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.",
            );
        }

        // SMG-MEM-006 (memory)
        if matches!(lang, Language::C | Language::Cpp)
            && low.contains("int len")
            && full_low.contains("memcpy(")
            && !full_low.contains("len < 0")
            && !full_low.contains("len >= 0")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-MEM-006",
                "CRITICAL",
                "Signed-to-unsigned integer truncation/sign-extension before bounds check or memcpy",
                rel_path,
                ln,
                "mem_signed_unsigned_trunc",
                SinkKind::MemorySafety,
                GuardKind::MemoryBounds,
                Confidence::Confirmed,
                "Use literal format strings, checked arithmetic, explicit bounds validation, and unwind guards across FFI.",
            );
        }

        // SMG-SQLI-004 (sqli)
        if matches!(lang, Language::Java | Language::Kotlin)
            && (low.contains("executequery(\"select") || low.contains("createnativequery(\"select"))
            && low.contains(" + ")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SQLI-004",
                "HIGH",
                "Java/Kotlin Statement.executeQuery or JPA createNativeQuery with string concatenation",
                rel_path,
                ln,
                "sqli_java_concat_query",
                SinkKind::SqlInjection,
                GuardKind::SqlSanitizer,
                Confidence::Confirmed,
                "Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.",
            );
        }

        // SMG-IDOR-008 (idor)
        if (low.contains("/webhook") || low.contains("webhook_handler"))
            && (full_low.contains("orders.update") || full_low.contains("mark_paid"))
            && !full_low.contains("hmac")
            && !full_low.contains("verify_signature")
            && !full_low.contains("constructevent")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-IDOR-008",
                "HIGH",
                "Webhook/callback update modifies order/payment by payload ID without HMAC signature check",
                rel_path,
                ln,
                "idor_webhook_unverified_order_update",
                SinkKind::IdorDbAccess,
                GuardKind::OwnershipCheck,
                Confidence::Confirmed,
                "Derive actor identity strictly from authenticated session state and verify resource ownership on every query.",
            );
        }

        // SMG-SQLI-013 (sqli)
        if (low.contains(".bulkcreate(req.body)") || low.contains(".insertmany(req.body)"))
            && !has_dom_san()
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SQLI-013",
                "HIGH",
                "ORM mass assignment: passing req.body directly into Model.create()/update() without allowlist",
                rel_path,
                ln,
                "sqli_orm_bulk_mass_assign",
                SinkKind::SqlInjection,
                GuardKind::SqlSanitizer,
                Confidence::Confirmed,
                "Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.",
            );
        }

        // SMG-DOS-013 (dos)
        if (low.contains("make([]byte,")
            || low.contains("vec::with_capacity(")
            || low.contains("buffer.alloc("))
            && (low.contains("packet_len")
                || low.contains("frame_len")
                || low.contains("header.length"))
            && !full_low.contains("max_")
            && !full_low.contains("min(")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-DOS-013",
                "HIGH",
                "Unchecked slice/allocation size from untrusted length prefix in binary protocol parser",
                rel_path,
                ln,
                "dos_unchecked_length_prefix_alloc",
                SinkKind::ResourceLeak,
                GuardKind::ResourceCleanup,
                Confidence::Confirmed,
                "Enforce strict upper bounds, timeouts, rate limits, and eviction caps on untrusted allocations and loops.",
            );
        }

        // SMG-CMDI-011 (cmdi)
        if !is_rust
            && (low.contains("new function(req.")
                || low.contains("vm.runinnewcontext(req.")
                || (matches!(lang, Language::Python) && low.contains("eval(request.")))
            && !has_dom_san()
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CMDI-011",
                "CRITICAL",
                "Dynamic code execution: eval()/exec()/new Function()/vm.runInNewContext() with untrusted input",
                rel_path,
                ln,
                "cmdi_dynamic_eval_exec",
                SinkKind::CommandInjection,
                GuardKind::CmdSanitizer,
                Confidence::Confirmed,
                "Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.",
            );
        }

        // SMG-FE-007 (frontend)
        if matches!(lang, Language::JavaScript | Language::TypeScript)
            && (low.contains("api_key=")
                || low.contains("secretkey={")
                || low.contains("dbpassword={"))
            && full_low.contains("\"use client\"")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-FE-007",
                "CRITICAL",
                "Next.js Server Component passes sensitive server object/secrets as props to Client Component",
                rel_path,
                ln,
                "fe_nextjs_server_secret_prop",
                SinkKind::FrontendContract,
                GuardKind::FrontendContract,
                Confidence::Confirmed,
                "Validate URL schemes, enforce strict CSP/SRI/noopener, and never leak server secrets to client bundles.",
            );
        }

        // SMG-CMDI-008 (cmdi)
        if matches!(lang, Language::C | Language::Cpp)
            && (low.contains("system(cmd")
                || low.contains("popen(cmd")
                || low.contains("system(buf"))
            && (full_low.contains("sprintf(") || full_low.contains("snprintf("))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CMDI-008",
                "CRITICAL",
                "C/C++ system() or popen() with non-constant formatted command buffer",
                rel_path,
                ln,
                "cmdi_c_system_formatted",
                SinkKind::CommandInjection,
                GuardKind::CmdSanitizer,
                Confidence::Confirmed,
                "Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.",
            );
        }

        // SMG-SSRF-006 (ssrf)
        if (low.contains("page.goto(req.")
            || low.contains("page.setcontent(req.")
            || low.contains("wkhtmltopdf")
            || low.contains("weasyprint("))
            && (low.contains("req.") || low.contains("request."))
            && !full_low.contains("allowlist")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SSRF-006",
                "CRITICAL",
                "Headless browser (Puppeteer/Playwright/wkhtmltopdf/WeasyPrint) renders untrusted HTML/URL (SSRF + file://)",
                rel_path,
                ln,
                "ssrf_headless_browser_render",
                SinkKind::Ssrf,
                GuardKind::SsrfSanitizer,
                Confidence::Confirmed,
                "Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.",
            );
        }

        // SMG-AUTH-010 (auth)
        if (low.contains("reset") || low.contains("forgot"))
            && (low.contains("x-forwarded-host")
                || low.contains("req.headers.host")
                || low.contains("request.host"))
            && (low.contains("http://") || low.contains("https://") || low.contains("token"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-AUTH-010",
                "CRITICAL",
                "Password reset link uses untrusted Host/X-Forwarded-Host header (host header poisoning)",
                rel_path,
                ln,
                "auth_reset_host_header_poison",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Enforce strict session regeneration, MFA state binding, rate limiting, and trusted host/key validation.",
            );
        }

        // SMG-OAUTH-011 (oauth)
        if low.contains("wantassertionssigned: false")
            || low.contains("wantassertionssigned=false")
            || low.contains("skip_signature_verification")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-OAUTH-011",
                "CRITICAL",
                "SAML XML signature wrapping (XSW) or unsigned assertion accepted in SSO handler",
                rel_path,
                ln,
                "oauth_saml_unsigned_assertion",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Verify SAML signatures, OIDC nonces, token audiences, refresh-token rotation, and allowlisted redirect URIs.",
            );
        }

        // SMG-CMDI-016 (cmdi)
        if (low.contains("ffmpeg ")
            || low.contains("convert ")
            || low.contains("ghostscript")
            || low.contains("gs -s"))
            && (low.contains("req.") || low.contains("upload") || low.contains("${"))
            && !full_low.contains("policy.xml")
            && !full_low.contains("sandbox")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CMDI-016",
                "CRITICAL",
                "ImageMagick / FFmpeg / Ghostscript / Pandoc invoked on untrusted media without sandbox/policy",
                rel_path,
                ln,
                "cmdi_media_tool_unsandboxed",
                SinkKind::CommandInjection,
                GuardKind::CmdSanitizer,
                Confidence::Confirmed,
                "Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.",
            );
        }

        // SMG-SQLI-015 (sqli)
        if (low.contains("esclient.search(") || low.contains("opensearch.search("))
            && (low.contains("painless") || low.contains("query_string"))
            && (low.contains("req.") || low.contains("${"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SQLI-015",
                "CRITICAL",
                "Elasticsearch / OpenSearch raw JSON query or Painless script injection from user input",
                rel_path,
                ln,
                "sqli_elasticsearch_painless_inj",
                SinkKind::SqlInjection,
                GuardKind::SqlSanitizer,
                Confidence::Confirmed,
                "Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.",
            );
        }

        // SMG-MOB-008 (mobile)
        if !is_rust
            && (low.contains("intent.getdata()") || low.contains("intent.data"))
            && (full_low.contains("loadurl(") || full_low.contains("startactivity("))
            && !full_low.contains("gethost()")
            && !full_low.contains("allowlist")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-MOB-008",
                "HIGH",
                "Android deep link / App Link URI parameters passed unvalidated into WebView or Intent",
                rel_path,
                ln,
                "mob_android_deeplink_unvalidated",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Use Keychain/EncryptedSharedPreferences, FLAG_IMMUTABLE PendingIntents, validated deep links, and redact release logs.",
            );
        }

        // SMG-PATH-010 (path)
        if (low.contains("fs.unlinksync(req.")
            || low.contains("os.remove(request.")
            || low.contains("rm -rf ${"))
            && !full_low.contains("realpath")
            && !full_low.contains("startswith(")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-PATH-010",
                "HIGH",
                "Arbitrary file delete (unlink/rm -rf) on user-controlled path without root confinement",
                rel_path,
                ln,
                "path_arbitrary_file_delete",
                SinkKind::PathTraversal,
                GuardKind::PathSanitizer,
                Confidence::Confirmed,
                "Canonicalize paths against a fixed root directory, reject symlinks, and strip path separators from filenames.",
            );
        }

        // SMG-XSS-009 (xss)
        if matches!(lang, Language::Php)
            && (low.contains("echo $_get")
                || low.contains("echo $_post")
                || low.contains("<?= $_get")
                || low.contains("<?= $_post"))
            && !low.contains("htmlspecialchars")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-XSS-009",
                "HIGH",
                "PHP echo / print / <?= ?> outputting $_GET/$_POST/$_REQUEST without htmlspecialchars",
                rel_path,
                ln,
                "xss_php_echo_unescaped",
                SinkKind::Xss,
                GuardKind::XssSanitizer,
                Confidence::Confirmed,
                "Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.",
            );
        }

        // SMG-CMDI-017 (cmdi)
        if (low.contains("crontab")
            || low.contains("cron.schedule(")
            || low.contains("systemd-run"))
            && (low.contains("req.body") || low.contains("user_cmd") || low.contains("${"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CMDI-017",
                "CRITICAL",
                "Cron / systemd timer / scheduled task command constructed from user-controlled parameters",
                rel_path,
                ln,
                "cmdi_cron_user_command",
                SinkKind::CommandInjection,
                GuardKind::CmdSanitizer,
                Confidence::Confirmed,
                "Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.",
            );
        }

        // SMG-STATE-002 (state)
        if (low.contains("req.body.price")
            || low.contains("req.body.total")
            || low.contains("req.body.discount"))
            && (full_low.contains("stripe")
                || full_low.contains("checkout")
                || full_low.contains("charge("))
            && !full_low.contains("db.products")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-STATE-002",
                "HIGH",
                "Checkout/fulfillment trusts client-submitted price, discount, tax, or total amount",
                rel_path,
                ln,
                "state_client_trusted_price",
                SinkKind::PaymentMutation,
                GuardKind::TxLock,
                Confidence::Confirmed,
                "Recompute prices server-side, reject negative amounts, deduplicate webhook event IDs, and enforce workflow states.",
            );
        }

        // SMG-OAUTH-013 (oauth)
        if low.contains(".well-known/openid-configuration")
            && (low.contains("req.") || low.contains("user_") || low.contains("${"))
            && !full_low.contains("allowlist")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-OAUTH-013",
                "HIGH",
                "OIDC discovery /.well-known/openid-configuration fetched from user-supplied issuer (SSRF)",
                rel_path,
                ln,
                "oauth_oidc_discovery_ssrf",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Verify SAML signatures, OIDC nonces, token audiences, refresh-token rotation, and allowlisted redirect URIs.",
            );
        }

        // SMG-CMDI-010 (cmdi)
        if (low.contains("git\", \"clone\"")
            || low.contains("rsync\",")
            || low.contains("tar\", \"-"))
            && (low.contains("req.") || low.contains("user_"))
            && !low.contains("\"--\"")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CMDI-010",
                "CRITICAL",
                "Argument injection: user input starting with '-' passed to git/tar/curl/rsync without '--' separator",
                rel_path,
                ln,
                "cmdi_arg_injection_no_dashdash",
                SinkKind::CommandInjection,
                GuardKind::CmdSanitizer,
                Confidence::Confirmed,
                "Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.",
            );
        }

        // SMG-XSS-010 (xss)
        if matches!(lang, Language::Ruby)
            && (low.contains(".html_safe") || low.contains("raw(params["))
            && (low.contains("params[") || low.contains("user_"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-XSS-010",
                "HIGH",
                "Rails .html_safe or raw() on user-controlled string",
                rel_path,
                ln,
                "xss_rails_html_safe",
                SinkKind::Xss,
                GuardKind::XssSanitizer,
                Confidence::Confirmed,
                "Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.",
            );
        }

        // SMG-SQLI-016 (sqli)
        if (low.contains("redis.eval(") || low.contains("r.eval("))
            && (low.contains("req.") || low.contains("${") || low.contains(" + "))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SQLI-016",
                "CRITICAL",
                "Redis Lua EVAL/EVALSHA or raw RESP command built with untrusted input",
                rel_path,
                ln,
                "sqli_redis_lua_eval_inj",
                SinkKind::SqlInjection,
                GuardKind::SqlSanitizer,
                Confidence::Confirmed,
                "Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.",
            );
        }

        // SMG-SQLI-017 (sqli)
        if (low.contains("order by ${args.") || low.contains("order by \" + args."))
            && full_low.contains("graphql")
            && !full_low.contains("allowlist")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SQLI-017",
                "HIGH",
                "GraphQL-to-SQL dynamic filter/sort translator interpolating field names directly",
                rel_path,
                ln,
                "sqli_graphql_dynamic_sort",
                SinkKind::SqlInjection,
                GuardKind::SqlSanitizer,
                Confidence::Confirmed,
                "Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.",
            );
        }

        // SMG-SSRF-011 (ssrf)
        if (low.contains("curl_setopt(") || low.contains("urllib.request.urlopen("))
            && (low.contains("req.") || low.contains("request.") || low.contains("$_"))
            && !full_low.contains("curlopt_protocols")
            && !full_low.contains("startswith(\"https://\")")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SSRF-011",
                "HIGH",
                "Non-HTTP schemes (file://, gopher://, dict://, ftp://) permitted in URL fetcher/curl",
                rel_path,
                ln,
                "ssrf_non_http_scheme_fetcher",
                SinkKind::Ssrf,
                GuardKind::SsrfSanitizer,
                Confidence::Confirmed,
                "Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.",
            );
        }

        // SMG-XSS-007 (xss)
        if low.contains("autoescape=false")
            || (matches!(lang, Language::Python)
                && low.contains("markup(")
                && (low.contains("request.") || low.contains("user_")))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-XSS-007",
                "HIGH",
                "Jinja2 /safe filter or Markup() or autoescape=False with untrusted data",
                rel_path,
                ln,
                "xss_jinja2_autoescape_markup",
                SinkKind::Xss,
                GuardKind::XssSanitizer,
                Confidence::Confirmed,
                "Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.",
            );
        }

        // SMG-IDOR-009 (idor)
        if (low.contains("/impersonate")
            || low.contains("act_as(")
            || low.contains("impersonateuser("))
            && !full_low.contains("superadmin")
            && !full_low.contains("audit_log")
            && !full_low.contains("auditlog")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-IDOR-009",
                "CRITICAL",
                "Admin impersonation / act-as endpoint lacks strict superadmin role check + audit log",
                rel_path,
                ln,
                "idor_admin_impersonation_no_audit",
                SinkKind::IdorDbAccess,
                GuardKind::OwnershipCheck,
                Confidence::Confirmed,
                "Derive actor identity strictly from authenticated session state and verify resource ownership on every query.",
            );
        }

        // SMG-SSRF-013 (ssrf)
        if (low.contains("proxy_pass $")
            || low.contains("createproxyserver")
            || low.contains("newsinglehostreverseproxy("))
            && (low.contains("req.headers") || low.contains("req.query") || low.contains("$arg_"))
            && !full_low.contains("allowlist")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SSRF-013",
                "CRITICAL",
                "Reverse proxy / API gateway dynamic upstream target constructed from request header/path",
                rel_path,
                ln,
                "ssrf_dynamic_proxy_upstream",
                SinkKind::Ssrf,
                GuardKind::SsrfSanitizer,
                Confidence::Confirmed,
                "Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.",
            );
        }

        // SMG-MEM-013 (memory)
        if matches!(lang, Language::C | Language::Cpp)
            && low.contains("int idx")
            && full_low.contains("[idx]")
            && !full_low.contains("idx >= 0")
            && !full_low.contains("idx < 0")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-MEM-013",
                "CRITICAL",
                "Out-of-bounds read/write via unchecked negative array index from signed integer",
                rel_path,
                ln,
                "mem_negative_array_index",
                SinkKind::MemorySafety,
                GuardKind::MemoryBounds,
                Confidence::Confirmed,
                "Use literal format strings, checked arithmetic, explicit bounds validation, and unwind guards across FFI.",
            );
        }

        // SMG-SSRF-015 (ssrf)
        if (low.contains("jdbc:") || low.contains("postgres://") || low.contains("mysql://"))
            && (low.contains("${req.")
                || low.contains("\" + req.")
                || low.contains("f\"postgres://"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SSRF-015",
                "CRITICAL",
                "Database/JDBC/Redis connection string constructed from user-controlled host/port",
                rel_path,
                ln,
                "ssrf_user_controlled_dsn",
                SinkKind::Ssrf,
                GuardKind::SsrfSanitizer,
                Confidence::Confirmed,
                "Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.",
            );
        }

        // SMG-DOS-002 (dos)
        if (low.contains("new regexp(req.")
            || low.contains("re.compile(request.")
            || low.contains("regex::new(&req"))
            && !has_dom_san()
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-DOS-002",
                "HIGH",
                "User-controlled regex pattern compiled directly (RegExp(req.query.q) / re.compile(input))",
                rel_path,
                ln,
                "dos_user_controlled_regex",
                SinkKind::ResourceLeak,
                GuardKind::ResourceCleanup,
                Confidence::Confirmed,
                "Enforce strict upper bounds, timeouts, rate limits, and eviction caps on untrusted allocations and loops.",
            );
        }

        // SMG-SSRF-003 (ssrf)
        if (low.contains("dns.lookup(") || low.contains("socket.gethostbyname("))
            && (full_low.contains("fetch(") || full_low.contains("requests.get("))
            && !full_low.contains("pinned")
            && !full_low.contains("connect_to")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SSRF-003",
                "HIGH",
                "SSRF guard vulnerable to DNS rebinding (resolves DNS twice instead of pinning resolved IP)",
                rel_path,
                ln,
                "ssrf_dns_rebinding_double_resolve",
                SinkKind::Ssrf,
                GuardKind::SsrfSanitizer,
                Confidence::Confirmed,
                "Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.",
            );
        }

        // SMG-SSRF-007 (ssrf)
        if (low.contains("webhook_url") || low.contains("webhookurl"))
            && (low.contains("fetch(")
                || low.contains("axios.post(")
                || low.contains("requests.post("))
            && !full_low.contains("is_private")
            && !full_low.contains("169.254")
            && !full_low.contains("safe_http")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SSRF-007",
                "HIGH",
                "Webhook delivery URL not validated against private/loopback/link-local ranges",
                rel_path,
                ln,
                "ssrf_unvalidated_webhook_url",
                SinkKind::Ssrf,
                GuardKind::SsrfSanitizer,
                Confidence::Confirmed,
                "Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.",
            );
        }

        // SMG-OAUTH-009 (oauth)
        if (low.contains("jwt.verify(") || low.contains("jwt.decode("))
            && full_low.contains("oauth")
            && !full_low.contains("audience")
            && !full_low.contains("aud")
            && !full_low.contains("scope")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-OAUTH-009",
                "CRITICAL",
                "OAuth2 token endpoint lacks audience/scope verification before granting privileged API access",
                rel_path,
                ln,
                "oauth_missing_aud_scope_check",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Verify SAML signatures, OIDC nonces, token audiences, refresh-token rotation, and allowlisted redirect URIs.",
            );
        }

        // SMG-ENG-006 (engine)
        if matches!(lang, Language::Rust)
            && !rel_path.contains("smg-")
            && (low.contains(".unwrap()") || low.contains(".expect("))
            && (low.contains("req.") || low.contains("payload.") || low.contains("query."))
            && (full_low.contains("axum")
                || full_low.contains("actix_web")
                || full_low.contains("rocket"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-ENG-006",
                "HIGH",
                "unwrap()/expect() on untrusted network/user input in server request handler (remote panic DoS)",
                rel_path,
                ln,
                "eng_rust_handler_unwrap_dos",
                SinkKind::MemorySafety,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Replace `unwrap()`/`expect()` on untrusted network input with fallible `?` error propagation.",
            );
        }

        // SMG-XSS-002 (xss)
        if matches!(lang, Language::JavaScript | Language::TypeScript)
            && (low.contains(".innerhtml = req.")
                || low.contains(".innerhtml = location.")
                || low.contains("document.write(location.")
                || low.contains(".insertadjacenthtml("))
            && !low.contains("dompurify")
            && !has_dom_san()
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-XSS-002",
                "HIGH",
                "Direct DOM sink: innerHTML / outerHTML / document.write / insertAdjacentHTML with untrusted data",
                rel_path,
                ln,
                "xss_dom_innerhtml_sink",
                SinkKind::Xss,
                GuardKind::XssSanitizer,
                Confidence::Confirmed,
                "Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.",
            );
        }

        // SMG-PATH-009 (path)
        if (low.contains("decodeuricomponent(") || low.contains("unquote("))
            && (low.contains("path.join(") || low.contains("readfile("))
            && !full_low.contains("realpath")
            && !full_low.contains("startswith(")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-PATH-009",
                "CRITICAL",
                "URL-decoded or double-encoded %2e%2e%2f traversal in reverse proxy / custom router",
                rel_path,
                ln,
                "path_double_encoded_traversal",
                SinkKind::PathTraversal,
                GuardKind::PathSanitizer,
                Confidence::Confirmed,
                "Canonicalize paths against a fixed root directory, reject symlinks, and strip path separators from filenames.",
            );
        }

        // SMG-MEM-010 (memory)
        if matches!(lang, Language::Rust)
            && !rel_path.contains("smg-")
            && full_low.contains("extern \"c\" fn")
            && (low.contains("panic!(") || low.contains(".unwrap()"))
            && !full_low.contains("catch_unwind")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-MEM-010",
                "HIGH",
                "Rust FFI extern 'C' callback panicking across FFI boundary (immediate UB)",
                rel_path,
                ln,
                "mem_rust_ffi_panic_ub",
                SinkKind::MemorySafety,
                GuardKind::MemoryBounds,
                Confidence::Confirmed,
                "Use literal format strings, checked arithmetic, explicit bounds validation, and unwind guards across FFI.",
            );
        }

        // SMG-AUTH-011 (auth)
        if (low.contains("/mfa/verify") || low.contains("/2fa/verify"))
            && !full_low.contains("mfa_pending")
            && !full_low.contains("step1")
            && !full_low.contains("challenge_id")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-AUTH-011",
                "CRITICAL",
                "MFA/2FA bypass via direct step-2 endpoint access without verified step-1 state",
                rel_path,
                ln,
                "auth_mfa_step2_bypass",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Enforce strict session regeneration, MFA state binding, rate limiting, and trusted host/key validation.",
            );
        }

        // SMG-MEM-008 (memory)
        if matches!(lang, Language::Rust)
            && !rel_path.contains("smg-")
            && low.contains("string::from_utf8_unchecked(")
            && !full_low.contains("from_utf8(")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-MEM-008",
                "HIGH",
                "Rust unsafe String::from_utf8_unchecked on untrusted external/network bytes",
                rel_path,
                ln,
                "mem_rust_from_utf8_unchecked",
                SinkKind::MemorySafety,
                GuardKind::MemoryBounds,
                Confidence::Confirmed,
                "Use literal format strings, checked arithmetic, explicit bounds validation, and unwind guards across FFI.",
            );
        }

        // SMG-SMUGGLE-001 (smuggle)
        if (low.contains("res.setheader(") || low.contains("response.headers["))
            && (low.contains("req.query.") || low.contains("request.args"))
            && !full_low.contains("replace(/[\\r\\n]")
            && !has_dom_san()
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SMUGGLE-001",
                "HIGH",
                "HTTP response header value contains unsanitized user input (CRLF injection / response splitting)",
                rel_path,
                ln,
                "smuggle_crlf_response_header",
                SinkKind::Misconfiguration,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Reject ambiguous CL/TE headers, strip CR/LF from headers/logs/SMTP fields, and preserve security headers.",
            );
        }

        // SMG-IDOR-003 (idor)
        if (low.contains("getsignedurl(") || low.contains("generate_presigned_url("))
            && (low.contains("req.query.")
                || low.contains("req.params.")
                || low.contains("request.args"))
            && !full_low.contains("owner")
            && !full_low.contains("acl")
            && !full_low.contains("tenant")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-IDOR-003",
                "HIGH",
                "File download/presigned URL endpoint serves object key from user input without ACL check",
                rel_path,
                ln,
                "idor_presigned_url_no_acl",
                SinkKind::IdorDbAccess,
                GuardKind::OwnershipCheck,
                Confidence::Confirmed,
                "Derive actor identity strictly from authenticated session state and verify resource ownership on every query.",
            );
        }

        // SMG-SQLI-011 (sqli)
        if (low.contains("ldap.search(")
            || low.contains("ldapsearch(")
            || low.contains("search_s("))
            && (low.contains("(uid=\" +") || low.contains("(uid=${") || low.contains("f\"(uid={"))
            && !full_low.contains("escape_filter_chars")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SQLI-011",
                "HIGH",
                "LDAP filter/DN constructed via string concatenation without RFC 4515 escaping",
                rel_path,
                ln,
                "sqli_ldap_filter_injection",
                SinkKind::SqlInjection,
                GuardKind::SqlSanitizer,
                Confidence::Confirmed,
                "Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.",
            );
        }

        // SMG-XSS-003 (xss)
        if matches!(lang, Language::JavaScript | Language::TypeScript)
            && (low.contains("location.href = req.")
                || low.contains("location.href = params.")
                || low.contains("window.open(params."))
            && !full_low.contains("startswith(\'https://\')")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-XSS-003",
                "HIGH",
                "DOM XSS via location.href / window.open / anchor href allowing javascript: or data: URI",
                rel_path,
                ln,
                "xss_dom_javascript_uri",
                SinkKind::Xss,
                GuardKind::XssSanitizer,
                Confidence::Confirmed,
                "Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.",
            );
        }

        // SMG-CMDI-018 (cmdi)
        if (low.contains("class.forname(req")
            || low.contains("type.gettype(req")
            || (matches!(lang, Language::Python)
                && low.contains("getattr(")
                && low.contains("request.")))
            && !full_low.contains("allowlist")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CMDI-018",
                "CRITICAL",
                "Unsafe reflection: Class.forName / Type.GetType / getattr() invoking arbitrary method from input",
                rel_path,
                ln,
                "cmdi_unsafe_reflection",
                SinkKind::CommandInjection,
                GuardKind::CmdSanitizer,
                Confidence::Confirmed,
                "Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.",
            );
        }

        // SMG-AI-013 (ai)
        if (low.contains("dangerouslysetinnerhtml") || low.contains("v-html"))
            && (low.contains("llm")
                || low.contains("assistant")
                || low.contains("chatmessage")
                || low.contains("markdown"))
            && !full_low.contains("dompurify")
            && !full_low.contains("sanitize")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-AI-013",
                "HIGH",
                "LLM-generated Markdown/HTML rendered in chat UI without DOMPurify (Markdown image exfil + XSS)",
                rel_path,
                ln,
                "ai_markdown_xss_no_dompurify",
                SinkKind::CommandInjection,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.",
            );
        }

        // SMG-OAUTH-005 (oauth)
        if (low.contains("verify_id_token(") || low.contains("verifyidtoken("))
            && !full_low.contains("nonce")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-OAUTH-005",
                "HIGH",
                "OIDC ID token nonce claim not verified against session nonce (replay attack)",
                rel_path,
                ln,
                "oauth_oidc_missing_nonce_verify",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Verify SAML signatures, OIDC nonces, token audiences, refresh-token rotation, and allowlisted redirect URIs.",
            );
        }

        // SMG-OAUTH-012 (oauth)
        if low.contains("relaystate")
            && (low.contains("res.redirect(") || low.contains("redirect("))
            && !full_low.contains("allowlist")
            && !full_low.contains("startswith(\"/\")")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-OAUTH-012",
                "HIGH",
                "SAML RelayState redirect unvalidated (open redirect post-SSO)",
                rel_path,
                ln,
                "oauth_saml_relaystate_redirect",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Verify SAML signatures, OIDC nonces, token audiences, refresh-token rotation, and allowlisted redirect URIs.",
            );
        }

        // SMG-SSRF-004 (ssrf)
        if (low.contains("allow_redirects=true")
            || low.contains("redirect: \'follow\'")
            || low.contains("maxredirects:"))
            && (full_low.contains("webhook") || full_low.contains("fetch_url"))
            && !full_low.contains("checkredirect")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SSRF-004",
                "HIGH",
                "SSRF bypass via HTTP 301/302 redirect following to internal/private IP without re-validating target",
                rel_path,
                ln,
                "ssrf_redirect_bypass",
                SinkKind::Ssrf,
                GuardKind::SsrfSanitizer,
                Confidence::Confirmed,
                "Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.",
            );
        }

        // SMG-SQLI-009 (sqli)
        if (low.contains("order by ${req.")
            || low.contains("group by ${req.")
            || low.contains("order by \" + req."))
            && !full_low.contains("allowlist")
            && !full_low.contains("allowed_columns")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SQLI-009",
                "HIGH",
                "Dynamic ORDER BY / GROUP BY / column name from user input without strict allowlist",
                rel_path,
                ln,
                "sqli_dynamic_order_by",
                SinkKind::SqlInjection,
                GuardKind::SqlSanitizer,
                Confidence::Confirmed,
                "Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.",
            );
        }

        // SMG-STATE-003 (state)
        if (low.contains("req.body.quantity") || low.contains("req.body.refund_amount"))
            && (full_low.contains("cart") || full_low.contains("refund"))
            && !full_low.contains("> 0")
            && !full_low.contains(">= 1")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-STATE-003",
                "HIGH",
                "Negative quantity or amount accepted in cart/transfer/refund endpoint (reverse credit)",
                rel_path,
                ln,
                "state_negative_qty_refund",
                SinkKind::PaymentMutation,
                GuardKind::TxLock,
                Confidence::Confirmed,
                "Recompute prices server-side, reject negative amounts, deduplicate webhook event IDs, and enforce workflow states.",
            );
        }

        // SMG-OAUTH-006 (oauth)
        if (low.contains("findbyemail(profile.email)")
            || low.contains("find_by_email(oauth_email)"))
            && !full_low.contains("email_verified")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-OAUTH-006",
                "CRITICAL",
                "OAuth2 social login auto-links account by unverified email (pre-account takeover)",
                rel_path,
                ln,
                "oauth_unverified_email_autolink",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Verify SAML signatures, OIDC nonces, token audiences, refresh-token rotation, and allowlisted redirect URIs.",
            );
        }

        // SMG-API-007 (api)
        if (low.contains("res.json(user)")
            || low.contains("return jsonify(user.__dict__)")
            || low.contains("res.send(account)"))
            && (full_low.contains("passwordhash") || full_low.contains("password_hash"))
            && !full_low.contains("select(")
            && !full_low.contains("omit(")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-API-007",
                "HIGH",
                "REST API leaks full DB model/passwordHash/internal fields directly in JSON response (excessive data exposure)",
                rel_path,
                ln,
                "api_excessive_data_exposure",
                SinkKind::Misconfiguration,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.",
            );
        }

        // SMG-QUEUE-007 (queue)
        if (low.contains("producer.send(")
            || low.contains("sqs.sendmessage(")
            || low.contains("channel.publish("))
            && (low.contains("password")
                || low.contains("ssn")
                || low.contains("credit_card")
                || low.contains("api_key"))
            && !full_low.contains("encrypt")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-QUEUE-007",
                "HIGH",
                "Sensitive PII/secrets/tokens serialized in plaintext into Kafka/SQS/RabbitMQ messages",
                rel_path,
                ln,
                "queue_plaintext_pii_secret",
                SinkKind::Misconfiguration,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Validate queue payload schemas, avoid unsafe deserialization, configure DLQs, and commit offsets after processing.",
            );
        }

        // SMG-RACE-004 (race)
        if (low.contains("os.path.exists(")
            || low.contains("fs.existssync(")
            || low.contains("access("))
            && lines[idx + 1..].iter().take(4).any(|l| {
                let s = l.to_ascii_lowercase();
                s.contains("open(") || s.contains("writefilesync(")
            })
            && !full_low.contains("o_excl")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-RACE-004",
                "HIGH",
                "Filesystem TOCTOU: access()/stat()/exists() followed by open()/write() on same path",
                rel_path,
                ln,
                "race_fs_toctou",
                SinkKind::ConcurrencyHazard,
                GuardKind::TxLock,
                Confidence::Confirmed,
                "Use atomic file flags (`O_CREAT|O_EXCL`) and optimistic version locks or `CHECK >= 0` constraints.",
            );
        }

        // SMG-PATH-004 (path)
        if (low.contains("fs.readfilesync(") || low.contains("open("))
            && (low.contains("upload") || low.contains("user_path"))
            && full_low.contains("symlink")
            && !full_low.contains("lstat")
            && !full_low.contains("o_nofollow")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-PATH-004",
                "HIGH",
                "Symlink traversal: file write/read follows attacker-created symlink outside sandbox directory",
                rel_path,
                ln,
                "path_symlink_escape",
                SinkKind::PathTraversal,
                GuardKind::PathSanitizer,
                Confidence::Confirmed,
                "Canonicalize paths against a fixed root directory, reject symlinks, and strip path separators from filenames.",
            );
        }

        // SMG-IDOR-012 (idor)
        if (low.contains("/jobs/:") || low.contains("/jobs/<") || low.contains("get_job_result("))
            && (full_low.contains("jobid") || full_low.contains("job_id"))
            && !full_low.contains("user_id")
            && !full_low.contains("owner_id")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-IDOR-012",
                "HIGH",
                "Background job status/result endpoint exposes job output by predictable jobId without owner check",
                rel_path,
                ln,
                "idor_job_status_no_owner",
                SinkKind::IdorDbAccess,
                GuardKind::OwnershipCheck,
                Confidence::Confirmed,
                "Derive actor identity strictly from authenticated session state and verify resource ownership on every query.",
            );
        }

        // SMG-SSRF-014 (ssrf)
        if (low.contains("/avatar") || low.contains("/proxy-image") || low.contains("/favicon"))
            && (low.contains("fetch(req.query") || low.contains("requests.get(request.args"))
            && !full_low.contains("max_bytes")
            && !full_low.contains("content-type")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SSRF-014",
                "HIGH",
                "Image/avatar/favicon proxy fetches arbitrary URL without size limit, timeout, or MIME check",
                rel_path,
                ln,
                "ssrf_image_proxy_unbounded",
                SinkKind::Ssrf,
                GuardKind::SsrfSanitizer,
                Confidence::Confirmed,
                "Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.",
            );
        }

        // SMG-SMUGGLE-002 (smuggle)
        if low.contains("transfer-encoding")
            && full_low.contains("content-length")
            && (low.contains("parse_headers") || low.contains("http_parser"))
            && !full_low.contains("400")
            && !full_low.contains("reject")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SMUGGLE-002",
                "HIGH",
                "HTTP parser accepts both Content-Length and Transfer-Encoding headers (CL.TE / TE.CL smuggling)",
                rel_path,
                ln,
                "smuggle_cl_te_ambiguous",
                SinkKind::Misconfiguration,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Reject ambiguous CL/TE headers, strip CR/LF from headers/logs/SMTP fields, and preserve security headers.",
            );
        }

        // SMG-DOS-011 (dos)
        if (low.contains("yaml.load(") || low.contains("jsyaml.load("))
            && (low.contains("req.body") || low.contains("request.data"))
            && !full_low.contains("max_aliases")
            && !low.contains("safe_load")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-DOS-011",
                "HIGH",
                "YAML alias bomb (billion laughs in YAML anchors/aliases) on untrusted YAML input",
                rel_path,
                ln,
                "dos_yaml_alias_bomb",
                SinkKind::ResourceLeak,
                GuardKind::ResourceCleanup,
                Confidence::Confirmed,
                "Enforce strict upper bounds, timeouts, rate limits, and eviction caps on untrusted allocations and loops.",
            );
        }

        // SMG-SMUGGLE-004 (smuggle)
        if low.contains(":authority")
            && full_low.contains("http/1.1")
            && !full_low.contains("reject")
            && !full_low.contains("crlf")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SMUGGLE-004",
                "HIGH",
                "HTTP/2 to HTTP/1.1 downgrade fails to reject CRLF/pseudo-header injection (H2.CL / H2.TE)",
                rel_path,
                ln,
                "smuggle_h2_downgrade_crlf",
                SinkKind::Misconfiguration,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Reject ambiguous CL/TE headers, strip CR/LF from headers/logs/SMTP fields, and preserve security headers.",
            );
        }

        // SMG-IDOR-007 (idor)
        if (low.contains("/orgs/:orgid/") || low.contains("/tenants/:tenantid/"))
            && (full_low.contains("findbyid(req.params.itemid)")
                || full_low.contains("findbyid(req.params.id)"))
            && !full_low.contains("orgid:")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-IDOR-007",
                "HIGH",
                "Nested resource route /orgs/:orgId/items/:itemId verifies orgId but not itemId belonging to orgId",
                rel_path,
                ln,
                "idor_nested_resource_unscoped",
                SinkKind::IdorDbAccess,
                GuardKind::OwnershipCheck,
                Confidence::Confirmed,
                "Derive actor identity strictly from authenticated session state and verify resource ownership on every query.",
            );
        }

        // SMG-STATE-007 (state)
        if (low.contains("stripe.webhooks.constructevent") || low.contains("webhook_event"))
            && (full_low.contains("fulfill") || full_low.contains("credit_balance"))
            && !full_low.contains("processed_events")
            && !full_low.contains("event.id")
            && !full_low.contains("idempotency")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-STATE-007",
                "HIGH",
                "Webhook replay without event_id deduplication triggers duplicate fulfillment/payout",
                rel_path,
                ln,
                "state_webhook_replay_no_dedup",
                SinkKind::PaymentMutation,
                GuardKind::TxLock,
                Confidence::Confirmed,
                "Recompute prices server-side, reject negative amounts, deduplicate webhook event IDs, and enforce workflow states.",
            );
        }

        // SMG-DAST-004 (dast)
        if low.contains("algorithms: [\"none\"")
            || low.contains("algorithms=[\"none\"")
            || low.contains("verify_signature\": false")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-DAST-004",
                "CRITICAL",
                "Live API accepts JWT with modified payload when alg changed to none or signature stripped",
                rel_path,
                ln,
                "dast_jwt_alg_none_accepted",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Enforce strict JWT algorithm allowlists, WebSocket Origin checks, and uniform HTTP verb authorization.",
            );
        }

        // SMG-HW-002 (hw)
        if matches!(lang, Language::C | Language::Cpp)
            && (low.contains("flash_write(")
                || low.contains("ota_write(")
                || low.contains("esp_ota_write("))
            && !full_low.contains("ed25519")
            && !full_low.contains("ecdsa")
            && !full_low.contains("verify_sig")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-HW-002",
                "CRITICAL",
                "OTA/SecureBoot firmware image flashed without Ed25519/ECDSA signature + monotonic anti-rollback check",
                rel_path,
                ln,
                "hw_ota_unsigned_flash",
                SinkKind::MemorySafety,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Verify Ed25519/ECDSA firmware signatures and monotonic anti-rollback counters before flashing OTA images.",
            );
        }

        // SMG-DOS-009 (dos)
        if (low.contains("go func(") || low.contains("tokio::spawn("))
            && (full_low.contains("http.request")
                || full_low.contains("axum::")
                || full_low.contains("actix_web"))
            && !full_low.contains("semaphore")
            && !full_low.contains("workerpool")
            && !rel_path.contains("smg-")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-DOS-009",
                "HIGH",
                "Unbounded goroutine/thread/tokio::spawn per request without semaphore/concurrency cap",
                rel_path,
                ln,
                "dos_unbounded_spawn_per_req",
                SinkKind::ResourceLeak,
                GuardKind::ResourceCleanup,
                Confidence::Confirmed,
                "Enforce strict upper bounds, timeouts, rate limits, and eviction caps on untrusted allocations and loops.",
            );
        }

        // SMG-AUTH-012 (auth)
        if (low.contains("verify_otp(")
            || low.contains("verifytotp(")
            || low.contains("check_otp("))
            && !full_low.contains("ratelimit")
            && !full_low.contains("rate_limit")
            && !full_low.contains("attempts")
            && !full_low.contains("lockout")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-AUTH-012",
                "HIGH",
                "MFA OTP brute-force: missing rate-limit or attempt lockout on OTP verification",
                rel_path,
                ln,
                "auth_mfa_otp_no_ratelimit",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Enforce strict session regeneration, MFA state binding, rate limiting, and trusted host/key validation.",
            );
        }

        // SMG-DOS-005 (dos)
        if (low.contains("limit(req.query.limit)")
            || low.contains("take(req.query.limit)")
            || low.contains(".limit(int(request.args"))
            && !full_low.contains("math.min(")
            && !full_low.contains("min(")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-DOS-005",
                "MEDIUM",
                "Unbounded pagination limit (LIMIT req.query.limit) without max page cap (DB OOM)",
                rel_path,
                ln,
                "dos_unbounded_pagination_limit",
                SinkKind::ResourceLeak,
                GuardKind::ResourceCleanup,
                Confidence::Heuristic,
                "Enforce strict upper bounds, timeouts, rate limits, and eviction caps on untrusted allocations and loops.",
            );
        }

        // SMG-AUTH-006 (auth)
        if (low.contains("req.session.userid =") || low.contains("session[\"user_id\"] ="))
            && !full_low.contains("regenerate(")
            && !full_low.contains("cycle_key(")
            && !full_low.contains("renew(")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-AUTH-006",
                "HIGH",
                "Session fixation: session ID not regenerated after login or privilege change",
                rel_path,
                ln,
                "auth_session_fixation",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Enforce strict session regeneration, MFA state binding, rate limiting, and trusted host/key validation.",
            );
        }

        // SMG-SMUGGLE-003 (smuggle)
        if low.contains("content-length")
            && (low.contains("headers.getall(") || low.contains("duplicate"))
            && !full_low.contains("400")
            && !full_low.contains("badrequest")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SMUGGLE-003",
                "HIGH",
                "Duplicate Content-Length headers with differing values not rejected with 400",
                rel_path,
                ln,
                "smuggle_duplicate_cl_accepted",
                SinkKind::Misconfiguration,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Reject ambiguous CL/TE headers, strip CR/LF from headers/logs/SMTP fields, and preserve security headers.",
            );
        }

        // SMG-OAUTH-014 (oauth)
        if low.contains("grant_type")
            && low.contains("authorization_code")
            && (full_low.contains("issue_token") || full_low.contains("create_token"))
            && !full_low.contains("delete_code")
            && !full_low.contains("used = true")
            && !full_low.contains("consumed")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-OAUTH-014",
                "HIGH",
                "OAuth2 authorization code not bound to single-use / client_id check on exchange",
                rel_path,
                ln,
                "oauth_authcode_reuse",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Verify SAML signatures, OIDC nonces, token audiences, refresh-token rotation, and allowlisted redirect URIs.",
            );
        }

        // SMG-SSRF-009 (ssrf)
        if (low.contains("res.redirect(req.query.next)")
            || low.contains("res.redirect(req.query.returnurl)")
            || low.contains("redirect(request.args.get(\"next\"))"))
            && !full_low.contains("allowlist")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SSRF-009",
                "HIGH",
                "Open redirect via unvalidated next/redirect/returnUrl query parameter",
                rel_path,
                ln,
                "ssrf_open_redirect_next",
                SinkKind::Ssrf,
                GuardKind::SsrfSanitizer,
                Confidence::Confirmed,
                "Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.",
            );
        }

        // SMG-DOS-008 (dos)
        if (low.contains("cache.set(req.") || low.contains("cache[req."))
            && !full_low.contains("lru")
            && !full_low.contains("maxsize")
            && !full_low.contains("ttl")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-DOS-008",
                "MEDIUM",
                "Unbounded in-memory cache/map/Vec growing per request without LRU/TTL eviction cap",
                rel_path,
                ln,
                "dos_unbounded_inmem_cache",
                SinkKind::ResourceLeak,
                GuardKind::ResourceCleanup,
                Confidence::Heuristic,
                "Enforce strict upper bounds, timeouts, rate limits, and eviction caps on untrusted allocations and loops.",
            );
        }

        // SMG-DAST-003 (dast)
        if (low.contains("checkorigin:") && low.contains("return true"))
            || (low.contains("websocket.upgrader{") && !full_low.contains("checkorigin"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-DAST-003",
                "HIGH",
                "Live WebSocket endpoint accepts cross-origin connection without Origin check (CSWSH)",
                rel_path,
                ln,
                "dast_ws_cswsh_no_origin",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Enforce strict JWT algorithm allowlists, WebSocket Origin checks, and uniform HTTP verb authorization.",
            );
        }

        // SMG-DEEP-001 (deep)
        if (low.contains("parsefloat(req.body.amount)")
            || low.contains("number(req.body.amount)")
            || low.contains("float(request.json[\"amount\"])"))
            && !full_low.contains("isfinite")
            && !full_low.contains("> 0")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-DEEP-001",
                "HIGH",
                "Live financial/mutation route accepts negative/NaN/Infinity/scientific-notation numeric payloads",
                rel_path,
                ln,
                "deep_negative_nan_amount",
                SinkKind::PaymentMutation,
                GuardKind::TxLock,
                Confidence::Confirmed,
                "Validate finite positive numeric bounds and enforce idempotency keys/row locks on financial mutations.",
            );
        }

        // SMG-AUTH-007 (auth)
        if (low.contains("/logout") || low.contains("fn logout(") || low.contains("def logout("))
            && (low.contains("clearcookie(") || low.contains("delete_cookie("))
            && !full_low.contains("destroy(")
            && !full_low.contains("revoke")
            && !full_low.contains("denylist")
            && !full_low.contains("blacklist")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-AUTH-007",
                "HIGH",
                "Session logout fails to invalidate server-side session token or JWT denylist",
                rel_path,
                ln,
                "auth_logout_no_server_invalidate",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Enforce strict session regeneration, MFA state binding, rate limiting, and trusted host/key validation.",
            );
        }

        // SMG-RACE-006 (race)
        if (low.contains("stock = stock -")
            || low.contains("inventory -=")
            || low.contains("seats_left -="))
            && !full_low.contains("version")
            && !full_low.contains("for update")
            && !full_low.contains("check (")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-RACE-006",
                "HIGH",
                "Inventory/seat reservation decrements stock without optimistic version lock or CHECK >= 0",
                rel_path,
                ln,
                "race_inventory_no_optimistic_lock",
                SinkKind::ConcurrencyHazard,
                GuardKind::TxLock,
                Confidence::Confirmed,
                "Use atomic file flags (`O_CREAT|O_EXCL`) and optimistic version locks or `CHECK >= 0` constraints.",
            );
        }

        // SMG-DAST-001 (dast)
        if (low.contains("req.method === \'post\'") || low.contains("req.method == \"post\""))
            && full_low.contains("requireauth")
            && low.contains("else")
            && !full_low.contains("405")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-DAST-001",
                "HIGH",
                "Live endpoint vulnerable to HTTP verb tampering (HEAD/PUT/OPTIONS bypassing GET/POST auth)",
                rel_path,
                ln,
                "dast_http_verb_tampering",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Enforce strict JWT algorithm allowlists, WebSocket Origin checks, and uniform HTTP verb authorization.",
            );
        }

        // SMG-DEEP-002 (deep)
        if (low.contains("/transfer") || low.contains("/withdraw") || low.contains("/redeem"))
            && (full_low.contains("update accounts set balance") || full_low.contains("balance -="))
            && !full_low.contains("idempotency")
            && !full_low.contains("for update")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-DEEP-002",
                "HIGH",
                "Live concurrent replay (10x parallel identical requests) triggers double-spend / duplicate creation",
                rel_path,
                ln,
                "deep_concurrent_replay_double_spend",
                SinkKind::PaymentMutation,
                GuardKind::TxLock,
                Confidence::Confirmed,
                "Validate finite positive numeric bounds and enforce idempotency keys/row locks on financial mutations.",
            );
        }

        // SMG-IAC-018 (config)
        if is_iac
            && (full_low.contains("aws_sqs_queue_policy")
                || full_low.contains("aws_sns_topic_policy")
                || full_low.contains("aws_ecr_repository_policy"))
            && (low.contains("\"principal\": \"*\"") || low.contains("principal = \"*\""))
            && !full_low.contains("aws:sourceaccount")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-IAC-018",
                "HIGH",
                "AWS SQS / SNS / ECR repository policy allows Principal:'*' without aws:SourceAccount condition",
                rel_path,
                ln,
                "iac_sqs_sns_ecr_wildcard_principal",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Restrict cloud/IaC policies to least privilege, enable encryption-at-rest, and turn on audit logging.",
            );
        }

        // SMG-XSS-004 (xss)
        if matches!(lang, Language::JavaScript | Language::TypeScript)
            && (low.contains("bypasssecuritytrusthtml(")
                || low.contains("bypasssecuritytrustscript(")
                || low.contains("bypasssecuritytrusturl("))
            && !low.contains("dompurify")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-XSS-004",
                "HIGH",
                "Angular bypassSecurityTrustHtml / bypassSecurityTrustUrl / bypassSecurityTrustScript on dynamic input",
                rel_path,
                ln,
                "xss_angular_bypass_trust",
                SinkKind::Xss,
                GuardKind::XssSanitizer,
                Confidence::Confirmed,
                "Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.",
            );
        }

        // SMG-MOB-004 (mobile)
        if !is_rust && low.contains("pendingintent.getactivity(") && !low.contains("flag_immutable")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-MOB-004",
                "HIGH",
                "Android implicit Intent or mutable PendingIntent hijacking (missing FLAG_IMMUTABLE)",
                rel_path,
                ln,
                "mob_android_mutable_pendingintent",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Use Keychain/EncryptedSharedPreferences, FLAG_IMMUTABLE PendingIntents, validated deep links, and redact release logs.",
            );
        }

        // SMG-IAC-017 (config)
        if is_iac
            && full_low.contains("aws_kms_key")
            && low.contains("enable_key_rotation")
            && low.contains("false")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-IAC-017",
                "HIGH",
                "AWS KMS key rotation disabled or overly permissive key policy Principal:'*'",
                rel_path,
                ln,
                "iac_kms_rotation_disabled",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Restrict cloud/IaC policies to least privilege, enable encryption-at-rest, and turn on audit logging.",
            );
        }

        // SMG-XSS-011 (xss)
        if !is_rust
            && (low.contains("th:utext=") || low.contains("@html.raw("))
            && !low.contains("sanitize")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-XSS-011",
                "HIGH",
                "JSP/Thymeleaf th:utext or Razor @Html.Raw() with untrusted input",
                rel_path,
                ln,
                "xss_thymeleaf_razor_raw",
                SinkKind::Xss,
                GuardKind::XssSanitizer,
                Confidence::Confirmed,
                "Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.",
            );
        }

        // SMG-MOB-014 (mobile)
        if !is_rust
            && (low.contains("asyncstorage.setitem(") || low.contains("prefs.setstring("))
            && (low.contains("token")
                || low.contains("jwt")
                || low.contains("password")
                || low.contains("secret"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-MOB-014",
                "HIGH",
                "Flutter/React Native stores JWT/secrets in SharedPreferences/AsyncStorage instead of SecureStorage",
                rel_path,
                ln,
                "mob_rn_flutter_plaintext_token",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Use Keychain/EncryptedSharedPreferences, FLAG_IMMUTABLE PendingIntents, validated deep links, and redact release logs.",
            );
        }

        // SMG-IAC-010 (config)
        if is_iac
            && full_low.contains("backend \"s3\"")
            && low.contains("encrypt")
            && low.contains("false")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-IAC-010",
                "HIGH",
                "Terraform remote state bucket lacks encryption or versioning or public access block",
                rel_path,
                ln,
                "iac_tf_state_unencrypted",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Restrict cloud/IaC policies to least privilege, enable encryption-at-rest, and turn on audit logging.",
            );
        }

        // SMG-MOB-007 (mobile)
        if matches!(lang, Language::Java | Language::Kotlin)
            && low.contains("getsharedpreferences(")
            && (full_low.contains("putstring(\"token")
                || full_low.contains("putstring(\"password")
                || full_low.contains("putstring(\"jwt"))
            && !full_low.contains("encryptedsharedpreferences")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-MOB-007",
                "HIGH",
                "Android sensitive token/password stored in plaintext SharedPreferences or external storage",
                rel_path,
                ln,
                "mob_android_sharedprefs_secret",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Use Keychain/EncryptedSharedPreferences, FLAG_IMMUTABLE PendingIntents, validated deep links, and redact release logs.",
            );
        }

        // SMG-AI-006 (ai)
        if (low.contains("mcpclient(") || low.contains("connectmcp("))
            && (low.contains("http://") || low.contains("https://") || low.contains("server_url"))
            && !full_low.contains("sha256")
            && !full_low.contains("pin")
            && !full_low.contains("digest")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-AI-006",
                "HIGH",
                "MCP client connects to dynamic/unverified MCP server without tool-schema hash pinning (rug-pull)",
                rel_path,
                ln,
                "ai_mcp_unpinned_server",
                SinkKind::CommandInjection,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.",
            );
        }

        // SMG-MOB-010 (mobile)
        if matches!(lang, Language::Swift)
            && low.contains("userdefaults.standard.set(")
            && (low.contains("token")
                || low.contains("password")
                || low.contains("secret")
                || low.contains("jwt"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-MOB-010",
                "HIGH",
                "iOS sensitive token stored in UserDefaults instead of Keychain",
                rel_path,
                ln,
                "mob_ios_userdefaults_secret",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Use Keychain/EncryptedSharedPreferences, FLAG_IMMUTABLE PendingIntents, validated deep links, and redact release logs.",
            );
        }

        // SMG-XSS-005 (xss)
        if !is_rust
            && (low.contains("{@html ") || low.contains("unsafehtml("))
            && !low.contains("dompurify")
            && !low.contains("sanitize")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-XSS-005",
                "HIGH",
                "Svelte {@html ...} or Lit unsafeHTML() rendering untrusted content",
                rel_path,
                ln,
                "xss_svelte_lit_unsafe_html",
                SinkKind::Xss,
                GuardKind::XssSanitizer,
                Confidence::Confirmed,
                "Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.",
            );
        }

        // SMG-AI-016 (ai)
        if (low.contains("json.loads(") || low.contains("json.parse("))
            && (low.contains("tool_call")
                || low.contains("function_call")
                || low.contains("llm_json"))
            && !full_low.contains("jsonschema")
            && !full_low.contains("pydantic")
            && !full_low.contains("zod")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-AI-016",
                "HIGH",
                "LLM structured output / JSON tool call trusted without strict JSON Schema validation",
                rel_path,
                ln,
                "ai_unvalidated_tool_json",
                SinkKind::CommandInjection,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.",
            );
        }

        // SMG-SMUGGLE-008 (smuggle)
        if has_nginx_server
            && low.starts_with("add_header ")
            && full_low.contains("location ")
            && !low.contains("strict-transport-security")
            && full_low.contains("strict-transport-security")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SMUGGLE-008",
                "MEDIUM",
                "Nginx add_header in child location block silently drops parent security headers",
                rel_path,
                ln,
                "smuggle_nginx_add_header_override",
                SinkKind::Misconfiguration,
                GuardKind::InputValidation,
                Confidence::Heuristic,
                "Reject ambiguous CL/TE headers, strip CR/LF from headers/logs/SMTP fields, and preserve security headers.",
            );
        }

        // SMG-AI-003 (ai)
        if (low.contains("while true") || low.contains("while (true)"))
            && (full_low.contains("tool_calls") || full_low.contains("agent_step"))
            && !full_low.contains("max_iter")
            && !full_low.contains("max_steps")
            && !full_low.contains("budget")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-AI-003",
                "MEDIUM",
                "Agent tool-execution loop missing max-iteration cap or token/cost budget governor",
                rel_path,
                ln,
                "ai_agent_unbounded_loop",
                SinkKind::CommandInjection,
                GuardKind::InputValidation,
                Confidence::Heuristic,
                "Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.",
            );
        }

        // SMG-OAUTH-004 (oauth)
        if (low.contains("response_type=token")
            || low.contains("response_type: \"token\"")
            || low.contains("response_type: \'token\'"))
            && (low.contains("oauth") || low.contains("authorize"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-OAUTH-004",
                "HIGH",
                "OAuth2 implicit flow (response_type=token) exposes access token in URL fragment",
                rel_path,
                ln,
                "oauth_implicit_flow_token",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Verify SAML signatures, OIDC nonces, token audiences, refresh-token rotation, and allowlisted redirect URIs.",
            );
        }

        // SMG-FE-014 (frontend)
        if has_manifest && (low.contains("\"<all_urls>\"") || low.contains("unsafe-eval")) {
            emit(
                &mut out,
                &mut seen,
                "SMG-FE-014",
                "HIGH",
                "Browser extension manifest requests broad <all_urls> host_permissions or eval in content script",
                rel_path,
                ln,
                "fe_browser_ext_all_urls",
                SinkKind::FrontendContract,
                GuardKind::FrontendContract,
                Confidence::Confirmed,
                "Validate URL schemes, enforce strict CSP/SRI/noopener, and never leak server secrets to client bundles.",
            );
        }

        // SMG-AI-014 (ai)
        if (low.contains("reactmarkdown") || low.contains("marked.parse("))
            && (full_low.contains("assistant") || full_low.contains("chat"))
            && !full_low.contains("allowedimage")
            && !full_low.contains("disallowedelements")
            && !full_low.contains("dompurify")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-AI-014",
                "HIGH",
                "LLM chat UI renders arbitrary external Markdown images ![...](https://attacker/leak?data=...) (zero-click exfil)",
                rel_path,
                ln,
                "ai_markdown_image_exfil",
                SinkKind::CommandInjection,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.",
            );
        }

        // SMG-MOB-011 (mobile)
        if matches!(lang, Language::Swift)
            && (low.contains("ksecattraccessiblealways")
                || low.contains("ksecattraccessiblealwaysthisdeviceonly"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-MOB-011",
                "MEDIUM",
                "iOS Keychain item uses kSecAttrAccessibleAlways instead of WhenUnlockedThisDeviceOnly",
                rel_path,
                ln,
                "mob_ios_keychain_accessible_always",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Heuristic,
                "Use Keychain/EncryptedSharedPreferences, FLAG_IMMUTABLE PendingIntents, validated deep links, and redact release logs.",
            );
        }

        // SMG-IAC-007 (config)
        if is_iac
            && (low.contains("enable_logging = false")
                || low.contains("is_multi_region_trail = false")
                || low.contains("enable_log_file_validation = false"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-IAC-007",
                "MEDIUM",
                "CloudTrail / VPC Flow Logs / S3 access logging / GCP Audit Logs disabled",
                rel_path,
                ln,
                "iac_audit_logging_disabled",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Heuristic,
                "Restrict cloud/IaC policies to least privilege, enable encryption-at-rest, and turn on audit logging.",
            );
        }

        // SMG-AI-009 (ai)
        if (low.contains("vectorstore.add")
            || low.contains("chroma.add")
            || low.contains("pinecone.upsert"))
            && (low.contains("html") || low.contains("pdf") || low.contains("scraped"))
            && !full_low.contains("sanitize")
            && !full_low.contains("strip_hidden")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-AI-009",
                "HIGH",
                "RAG document ingestion indexes untrusted external HTML/PDF without prompt-injection/hidden-text sanitization",
                rel_path,
                ln,
                "ai_rag_unsanitized_ingest",
                SinkKind::CommandInjection,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.",
            );
        }

        // SMG-API-004 (api)
        if (low.contains("grpc.insecure_channel(")
            || low.contains("grpc.withinsecure(")
            || low.contains("insecure.newcredentials()"))
            && !low.contains("localhost")
            && !low.contains("127.0.0.1")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-API-004",
                "HIGH",
                "gRPC server started without TLS (grpc.insecure_channel / NewServer without Creds)",
                rel_path,
                ln,
                "api_grpc_insecure_no_tls",
                SinkKind::Misconfiguration,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.",
            );
        }

        // SMG-FE-013 (frontend)
        if has_sw_fetch
            && (low.contains("/api/me")
                || low.contains("/api/account")
                || low.contains("authorization"))
            && low.contains("cache.put(")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-FE-013",
                "HIGH",
                "Service Worker caches authenticated/private API responses across user sessions",
                rel_path,
                ln,
                "fe_sw_caches_private_api",
                SinkKind::FrontendContract,
                GuardKind::FrontendContract,
                Confidence::Confirmed,
                "Validate URL schemes, enforce strict CSP/SRI/noopener, and never leak server secrets to client bundles.",
            );
        }

        // SMG-ZIP-003 (zip)
        if (low.contains("zipfile.extractall(")
            || low.contains("unzipper.extract(")
            || low.contains("zip.openreader("))
            && !full_low.contains("max_size")
            && !full_low.contains("max_entries")
            && !full_low.contains("limitreader")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-ZIP-003",
                "MEDIUM",
                "Archive decompression without max uncompressed size / entry count / compression ratio limit (Zip Bomb)",
                rel_path,
                ln,
                "zip_bomb_no_size_cap",
                SinkKind::PathTraversal,
                GuardKind::PathSanitizer,
                Confidence::Heuristic,
                "Reject symlink/hardlink archive entries escaping the target root and cap total uncompressed size and entry count.",
            );
        }

        // SMG-API-011 (api)
        if (low.contains("text/event-stream")
            || low.contains("wss.on(\'connection\'")
            || low.contains("wss.on(\"connection\""))
            && !full_low.contains("verify")
            && !full_low.contains("auth")
            && !full_low.contains("token")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-API-011",
                "HIGH",
                "Server-Sent Events (SSE) or WebSocket stream lacks auth check on initial upgrade/connect",
                rel_path,
                ln,
                "api_sse_ws_unauth",
                SinkKind::Misconfiguration,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.",
            );
        }

        // SMG-CSRF-007 (csrf)
        if (low.contains("graphql") && low.contains("app.get("))
            && full_low.contains("mutation")
            && !full_low.contains("x-apollo-operation-name")
            && !full_low.contains("csrf")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CSRF-007",
                "HIGH",
                "GraphQL mutation endpoint accepts GET or form-encoded POST without CSRF header check",
                rel_path,
                ln,
                "csrf_graphql_get_mutation",
                SinkKind::Csrf,
                GuardKind::CsrfProtection,
                Confidence::Confirmed,
                "Require POST with JSON content-type and HMAC-bound CSRF tokens for all state-changing mutations.",
            );
        }

        // SMG-MOB-015 (mobile)
        if matches!(
            lang,
            Language::Java | Language::Kotlin | Language::Swift | Language::Dart
        ) && (low.contains("log.d(") || low.contains("nslog(") || low.contains("print("))
            && (low.contains("accesstoken") || low.contains("bearer ") || low.contains("password"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-MOB-015",
                "HIGH",
                "Mobile app logs sensitive auth tokens/PII via Log.d / print / NSLog in release builds",
                rel_path,
                ln,
                "mob_release_log_sensitive_token",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Use Keychain/EncryptedSharedPreferences, FLAG_IMMUTABLE PendingIntents, validated deep links, and redact release logs.",
            );
        }

        // SMG-API-006 (api)
        if low.contains("grpc.newserver()")
            && !full_low.contains("unaryinterceptor")
            && !full_low.contains("streaminterceptor")
            && !full_low.contains("chainunaryinterceptor")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-API-006",
                "CRITICAL",
                "gRPC service missing per-RPC auth interceptor (unary/stream interceptor omitted)",
                rel_path,
                ln,
                "api_grpc_no_auth_interceptor",
                SinkKind::Misconfiguration,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.",
            );
        }

        // SMG-XSS-006 (xss)
        if matches!(lang, Language::JavaScript | Language::TypeScript)
            && (low.contains(").html(req.")
                || low.contains(").html(params.")
                || low.contains(").append(location."))
            && !low.contains("dompurify")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-XSS-006",
                "HIGH",
                "jQuery .html() / .append() / $() selector XSS with untrusted input",
                rel_path,
                ln,
                "xss_jquery_html_sink",
                SinkKind::Xss,
                GuardKind::XssSanitizer,
                Confidence::Confirmed,
                "Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.",
            );
        }

        // SMG-FE-009 (frontend)
        if (low.contains("<script src=\"https://cdn.")
            || low.contains("<script src=\'https://cdn."))
            && !low.contains("integrity=")
            && !is_rust
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-FE-009",
                "MEDIUM",
                "External <script> or <link> CDN resource loaded without Subresource Integrity (integrity=sha384-...)",
                rel_path,
                ln,
                "fe_cdn_script_no_sri",
                SinkKind::FrontendContract,
                GuardKind::FrontendContract,
                Confidence::Heuristic,
                "Validate URL schemes, enforce strict CSP/SRI/noopener, and never leak server secrets to client bundles.",
            );
        }

        // SMG-SMUGGLE-009 (smuggle)
        if (low.contains("sendmail(") || low.contains("nodemailer") || low.contains("smtplib"))
            && (low.contains("subject: req.")
                || low.contains("to: req.")
                || low.contains("from: req."))
            && !full_low.contains("replace(/[\\r\\n]")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SMUGGLE-009",
                "HIGH",
                "SMTP/Email header injection via unsanitized CR/LF in To/Subject/From fields",
                rel_path,
                ln,
                "smuggle_smtp_header_injection",
                SinkKind::Misconfiguration,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Reject ambiguous CL/TE headers, strip CR/LF from headers/logs/SMTP fields, and preserve security headers.",
            );
        }

        // SMG-API-008 (api)
        if (low.contains("res.status(500).json(") || low.contains("res.status(500).send("))
            && (low.contains("err.stack")
                || low.contains("error.stack")
                || low.contains("traceback.format_exc()"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-API-008",
                "MEDIUM",
                "API returns raw stack trace / SQL error / internal file paths in 500 error responses",
                rel_path,
                ln,
                "api_raw_stacktrace_500",
                SinkKind::Misconfiguration,
                GuardKind::Auth,
                Confidence::Heuristic,
                "Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.",
            );
        }

        // SMG-QUEUE-008 (queue)
        if (low.contains("producer.send(") || low.contains("channel.publish("))
            && (low.contains("req.body.topic")
                || low.contains("req.params.queue")
                || low.contains("request.json[\"routing_key\"]"))
            && !full_low.contains("allowlist")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-QUEUE-008",
                "HIGH",
                "Dynamic queue/topic/routing-key name constructed from user input without allowlist",
                rel_path,
                ln,
                "queue_dynamic_topic_injection",
                SinkKind::Misconfiguration,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Validate queue payload schemas, avoid unsafe deserialization, configure DLQs, and commit offsets after processing.",
            );
        }

        // SMG-API-005 (api)
        if (low.contains("reflection.register(") || low.contains("enable_server_reflection"))
            && !full_low.contains("is_dev")
            && !full_low.contains("development")
            && !full_low.contains("interceptor")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-API-005",
                "HIGH",
                "gRPC reflection enabled in production without auth interceptor",
                rel_path,
                ln,
                "api_grpc_reflection_prod",
                SinkKind::Misconfiguration,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.",
            );
        }

        // SMG-XSS-013 (xss)
        if !is_rust
            && (low.contains("image/svg+xml") || low.contains("content-type\", \"text/html\""))
            && (full_low.contains("upload") || full_low.contains("user_file"))
            && !full_low.contains("sandbox")
            && !full_low.contains("attachment")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-XSS-013",
                "HIGH",
                "User-uploaded SVG/HTML served inline with Content-Type image/svg+xml or text/html without CSP sandbox",
                rel_path,
                ln,
                "xss_inline_svg_upload",
                SinkKind::Xss,
                GuardKind::XssSanitizer,
                Confidence::Confirmed,
                "Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.",
            );
        }

        // SMG-API-009 (api)
        if (low.contains("swaggerui.setup(")
            || low.contains("app.use(\'/docs\'")
            || low.contains("app.use(\"/swagger\""))
            && !full_low.contains("auth")
            && !full_low.contains("node_env")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-API-009",
                "MEDIUM",
                "Swagger/OpenAPI UI (/docs, /swagger-ui) exposed publicly without authentication in production",
                rel_path,
                ln,
                "api_swagger_public_prod",
                SinkKind::Misconfiguration,
                GuardKind::Auth,
                Confidence::Heuristic,
                "Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.",
            );
        }

        // SMG-FE-010 (frontend)
        if !is_rust
            && low.contains("target=\"_blank\"")
            && !low.contains("noopener")
            && !low.contains("noreferrer")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-FE-010",
                "MEDIUM",
                "Tabnabbing: window.open(..., '_blank') or target='_blank' without noopener,noreferrer",
                rel_path,
                ln,
                "fe_tabnabbing_no_noopener",
                SinkKind::FrontendContract,
                GuardKind::FrontendContract,
                Confidence::Heuristic,
                "Validate URL schemes, enforce strict CSP/SRI/noopener, and never leak server secrets to client bundles.",
            );
        }

        // SMG-FE-012 (frontend)
        if !is_rust
            && low.contains("content-security-policy")
            && (low.contains("\'unsafe-eval\'")
                || (low.contains("script-src") && low.contains("\'unsafe-inline\'")))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-FE-012",
                "MEDIUM",
                "CSP header contains unsafe-inline or unsafe-eval or wildcard https: in script-src",
                rel_path,
                ln,
                "fe_csp_unsafe_inline_eval",
                SinkKind::FrontendContract,
                GuardKind::FrontendContract,
                Confidence::Heuristic,
                "Validate URL schemes, enforce strict CSP/SRI/noopener, and never leak server secrets to client bundles.",
            );
        }

        // SMG-QUEUE-003 (queue)
        if (low.contains("consumer.run(") || low.contains("channel.consume("))
            && low.contains("json.parse(")
            && !full_low.contains("zod")
            && !full_low.contains("ajv")
            && !full_low.contains("joi")
            && !full_low.contains("validate")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-QUEUE-003",
                "HIGH",
                "Queue consumer lacks schema validation on untrusted message payload",
                rel_path,
                ln,
                "queue_consumer_no_schema_val",
                SinkKind::Misconfiguration,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Validate queue payload schemas, avoid unsafe deserialization, configure DLQs, and commit offsets after processing.",
            );
        }

        // SMG-API-002 (api)
        if (low.contains("new apolloserver(") || low.contains("graphqlhttp("))
            && !full_low.contains("complexity")
            && !full_low.contains("costlimit")
            && !full_low.contains("maxaliases")
            && !full_low.contains("validationrules")
            && !full_low.contains("depthlimit")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-API-002",
                "MEDIUM",
                "GraphQL query complexity/cost limit or alias batching limit missing (batching brute-force)",
                rel_path,
                ln,
                "api_graphql_no_complexity_limit",
                SinkKind::Misconfiguration,
                GuardKind::Auth,
                Confidence::Heuristic,
                "Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.",
            );
        }

        // SMG-API-014 (api)
        if (low.contains("methodoverride(") || low.contains("x-http-method-override"))
            && !full_low.contains("allowlist")
            && !is_rust
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-API-014",
                "HIGH",
                "HTTP method override header (X-HTTP-Method-Override) accepted, bypassing proxy ACLs",
                rel_path,
                ln,
                "api_http_method_override",
                SinkKind::Misconfiguration,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.",
            );
        }

        // SMG-STATE-005 (state)
        if (low.contains("/kyc/complete")
            || low.contains("/onboarding/finish")
            || low.contains("/approval/finalize"))
            && !full_low.contains("step_verified")
            && !full_low.contains("prior_step")
            && !full_low.contains("kyc_status")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-STATE-005",
                "HIGH",
                "Multi-step onboarding/KYC/approval workflow skips required intermediate step via direct API call",
                rel_path,
                ln,
                "state_workflow_step_skip",
                SinkKind::PaymentMutation,
                GuardKind::TxLock,
                Confidence::Confirmed,
                "Recompute prices server-side, reject negative amounts, deduplicate webhook event IDs, and enforce workflow states.",
            );
        }

        // SMG-API-003 (api)
        if (low.contains("introspection: true")
            || low.contains("playground: true")
            || low.contains("graphiql: true"))
            && !low.contains("development")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-API-003",
                "MEDIUM",
                "GraphQL introspection or GraphiQL/Playground enabled in production",
                rel_path,
                ln,
                "api_graphql_introspection_prod",
                SinkKind::Misconfiguration,
                GuardKind::Auth,
                Confidence::Heuristic,
                "Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.",
            );
        }

        // SMG-CSRF-010 (csrf)
        if low.contains("req.cookies.csrf")
            && (low.contains("=== req.headers[\'x-csrf-token\']")
                || low.contains("=== req.body._csrf"))
            && !full_low.contains("hmac")
            && !full_low.contains("createhmac")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CSRF-010",
                "HIGH",
                "Double-submit CSRF cookie lacks HMAC binding to user session (subdomain cookie tossing bypass)",
                rel_path,
                ln,
                "csrf_double_submit_no_hmac",
                SinkKind::Csrf,
                GuardKind::CsrfProtection,
                Confidence::Confirmed,
                "Require POST with JSON content-type and HMAC-bound CSRF tokens for all state-changing mutations.",
            );
        }

        // SMG-API-013 (api)
        if (low.contains("/batch") || low.contains("/bulk"))
            && (low.contains("req.body.items") || low.contains("req.body.requests"))
            && !full_low.contains(".length >")
            && !full_low.contains("max_batch")
            && !full_low.contains("slice(0,")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-API-013",
                "MEDIUM",
                "Batch/bulk API endpoint lacks max batch array size cap (amplification DoS)",
                rel_path,
                ln,
                "api_batch_no_size_cap",
                SinkKind::Misconfiguration,
                GuardKind::Auth,
                Confidence::Heuristic,
                "Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.",
            );
        }

        // SMG-AUTH-019 (auth)
        if low.contains("req.query.api_key")
            || low.contains("req.query.apikey")
            || low.contains("request.args.get(\"api_key\")")
            || low.contains("request.args.get('api_key')")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-AUTH-019",
                "MEDIUM",
                "API key accepted in URL query string instead of Authorization header (log/referrer leak)",
                rel_path,
                ln,
                "auth_apikey_in_query",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Heuristic,
                "Enforce strict session regeneration, MFA state binding, rate limiting, and trusted host/key validation.",
            );
        }

        // SMG-QUEUE-009 (queue)
        if (low.contains("commitoffsets(") || low.contains("consumer.commit("))
            && full_low.contains("processmessage(")
            && idx < lines.len().saturating_sub(1)
            && lines[idx + 1..]
                .iter()
                .take(6)
                .any(|l| l.to_ascii_lowercase().contains("processmessage("))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-QUEUE-009",
                "MEDIUM",
                "Batch message processor commits offset before processing completes (silent data loss)",
                rel_path,
                ln,
                "queue_commit_before_process",
                SinkKind::Misconfiguration,
                GuardKind::InputValidation,
                Confidence::Heuristic,
                "Validate queue payload schemas, avoid unsafe deserialization, configure DLQs, and commit offsets after processing.",
            );
        }

        // SMG-SMUGGLE-010 (smuggle)
        if (low.contains("logger.info(") || low.contains("log.info(") || low.contains("audit_log("))
            && (low.contains("req.headers[\'user-agent\']")
                || low.contains("req.query.")
                || low.contains("request.args"))
            && !full_low.contains("replace(/[\\r\\n]")
            && !low.contains("json.stringify")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SMUGGLE-010",
                "MEDIUM",
                "Log injection / CRLF log forging writing raw user input into structured/audit logs",
                rel_path,
                ln,
                "smuggle_crlf_log_forging",
                SinkKind::Misconfiguration,
                GuardKind::InputValidation,
                Confidence::Heuristic,
                "Reject ambiguous CL/TE headers, strip CR/LF from headers/logs/SMTP fields, and preserve security headers.",
            );
        }

        // SMG-API-012 (api)
        if (low.contains("req.query.filter") || low.contains("request.args.get(\"filter\")"))
            && (low.contains("find(") || low.contains("where("))
            && !full_low.contains("tenant_id")
            && !full_low.contains("deleted_at is null")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-API-012",
                "HIGH",
                "API pagination/search exposes hidden/soft-deleted/other-tenant records via filter parameter",
                rel_path,
                ln,
                "api_filter_tenant_leak",
                SinkKind::Misconfiguration,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.",
            );
        }

        // SMG-K8S-009 (k8s)
        if is_yaml
            && full_low.contains("kind: deployment")
            && low.contains("serviceaccountname:")
            && !full_low.contains("automountserviceaccounttoken: false")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-K8S-009",
                "MEDIUM",
                "Kubernetes Pod mounts default ServiceAccount token (missing automountServiceAccountToken: false)",
                rel_path,
                ln,
                "k8s_default_sa_token_automount",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Heuristic,
                "Disable default ServiceAccount token automount and configure explicit CPU/memory resource limits.",
            );
        }

        // SMG-DOS-003 (dos)
        if matches!(lang, Language::Go)
            && low.contains("http.listenandserve(")
            && !full_low.contains("readheadertimeout")
            && !full_low.contains("readtimeout")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-DOS-003",
                "MEDIUM",
                "HTTP server/client missing read/write/idle timeouts (Slowloris / connection exhaustion)",
                rel_path,
                ln,
                "dos_http_server_no_timeouts",
                SinkKind::ResourceLeak,
                GuardKind::ResourceCleanup,
                Confidence::Heuristic,
                "Enforce strict upper bounds, timeouts, rate limits, and eviction caps on untrusted allocations and loops.",
            );
        }

        // SMG-DOS-010 (dos)
        if (low.contains("bcrypt.hash(")
            || low.contains("argon2.hash(")
            || low.contains("puppeteer.launch("))
            && (full_low.contains("app.post(") || full_low.contains("router.post("))
            && !full_low.contains("ratelimit")
            && !full_low.contains("throttle")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-DOS-010",
                "MEDIUM",
                "Expensive CPU/crypto endpoint (bcrypt/PDF/image resize/search) missing rate limiting",
                rel_path,
                ln,
                "dos_expensive_endpoint_no_ratelimit",
                SinkKind::ResourceLeak,
                GuardKind::ResourceCleanup,
                Confidence::Heuristic,
                "Enforce strict upper bounds, timeouts, rate limits, and eviction caps on untrusted allocations and loops.",
            );
        }

        // SMG-QUEUE-005 (queue)
        if ((low.contains("channel.consume(")
            && (full_low.contains("requeue: true") || full_low.contains("nack(")))
            || (low.contains("new worker(")
                && (full_low.contains("attempts: 0")
                    || full_low.contains("attempts: infinity")
                    || full_low.contains("retry: true"))))
            && !full_low.contains("deadletter")
            && !full_low.contains("dlq")
            && !full_low.contains("maxretries")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-QUEUE-005",
                "MEDIUM",
                "Queue consumer missing dead-letter queue (DLQ) / max retry cap (poison-pill infinite loop)",
                rel_path,
                ln,
                "queue_missing_dlq_retry_cap",
                SinkKind::Misconfiguration,
                GuardKind::InputValidation,
                Confidence::Heuristic,
                "Validate queue payload schemas, avoid unsafe deserialization, configure DLQs, and commit offsets after processing.",
            );
        }

        // SMG-AUTH-017 (auth)
        if (low.contains("user not found")
            || low.contains("email does not exist")
            || low.contains("account does not exist"))
            && (full_low.contains("invalid password") || full_low.contains("wrong password"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-AUTH-017",
                "MEDIUM",
                "Account enumeration via distinct error/timing on login/reset/register endpoints",
                rel_path,
                ln,
                "auth_account_enumeration",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Heuristic,
                "Enforce strict session regeneration, MFA state binding, rate limiting, and trusted host/key validation.",
            );
        }

        // SMG-K8S-008 (k8s)
        if is_yaml
            && full_low.contains("kind: deployment")
            && low.contains("containers:")
            && !full_low.contains("limits:")
            && !full_low.contains("readonlyrootfilesystem: true")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-K8S-008",
                "MEDIUM",
                "Kubernetes container omits CPU/memory limits (noisy neighbor / cluster OOM DoS)",
                rel_path,
                ln,
                "k8s_container_missing_limits",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Heuristic,
                "Disable default ServiceAccount token automount and configure explicit CPU/memory resource limits.",
            );
        }

        // SMG-OAUTH-010 (oauth)
        if low.contains("refresh_token")
            && (low.contains("issue_access_token") || low.contains("sign_token"))
            && !full_low.contains("rotate")
            && !full_low.contains("revoke")
            && !full_low.contains("family")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-OAUTH-010",
                "HIGH",
                "OAuth2 refresh token reuse not detected or rotated (stolen refresh token persists)",
                rel_path,
                ln,
                "oauth_refresh_token_no_rotation",
                SinkKind::AuthMutation,
                GuardKind::Auth,
                Confidence::Confirmed,
                "Verify SAML signatures, OIDC nonces, token audiences, refresh-token rotation, and allowlisted redirect URIs.",
            );
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_phase2b_wave2_taint_and_breadth_tp_and_zero_fp() {
        // AI-002: LLM output -> eval
        let ai_vuln = "result = eval(llm_output)\n";
        assert!(
            scan_wave2_taint_breadth("app/agent.py", Language::Python, ai_vuln)
                .iter()
                .any(|f| f.rule_id == "SMG-AI-002")
        );

        // CMDI-002: Node child_process.execSync template literal
        let cmdi_vuln = "child_process.exec(`ls ${req.query.dir}`);\n";
        assert!(
            scan_wave2_taint_breadth("src/run.ts", Language::TypeScript, cmdi_vuln)
                .iter()
                .any(|f| f.rule_id == "SMG-CMDI-002")
        );

        // SQLI-010: MongoDB req.body find
        let nosql_vuln = "const u = await User.findOne(req.body);\n";
        assert!(
            scan_wave2_taint_breadth("src/login.js", Language::JavaScript, nosql_vuln)
                .iter()
                .any(|f| f.rule_id == "SMG-SQLI-010")
        );

        // SSRF-009: Open redirect
        let redir_vuln = "res.redirect(req.query.next);\n";
        assert!(
            scan_wave2_taint_breadth("src/auth.ts", Language::TypeScript, redir_vuln)
                .iter()
                .any(|f| f.rule_id == "SMG-SSRF-009")
        );

        // XSS-004: Angular bypassSecurityTrustHtml
        let xss_vuln = "this.sanitizer.bypassSecurityTrustHtml(userBio);\n";
        assert!(
            scan_wave2_taint_breadth("src/card.ts", Language::TypeScript, xss_vuln)
                .iter()
                .any(|f| f.rule_id == "SMG-XSS-004")
        );

        // WEB3-001: Solidity reentrancy CEI
        let web3_vuln = "contract Bank {\n  function withdraw() external {\n    (bool ok,) = msg.sender.call{value: balances[msg.sender]}(\"\");\n    balances[msg.sender] = 0;\n  }\n}\n";
        assert!(
            scan_wave2_taint_breadth("contracts/Bank.sol", Language::Solidity, web3_vuln)
                .iter()
                .any(|f| f.rule_id == "SMG-WEB3-001")
        );

        // Zero-FP on test path
        assert!(
            scan_wave2_taint_breadth("tests/agent.test.py", Language::Python, ai_vuln).is_empty()
        );
    }
}
