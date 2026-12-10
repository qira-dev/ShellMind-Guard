use super::{is_rust_test_subtree, make_phase9_finding};
use crate::ast::{
    Confidence, GuardKind, LocalStaticFinding, LockHeldCall, LockOrderEdge, SinkKind, SymbolInfo,
    node_text, strip_comments,
};
use crate::lattice::{LatticeFinding, TraceHop};
use petgraph::graph::{DiGraph, NodeIndex};
use regex::Regex;
use smg_core::Language;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::OnceLock;
use tree_sitter::Node;

#[derive(Clone, Debug)]
struct ActiveLock {
    norm_name: String,
    guard_var: Option<String>,
    line: usize,
    scope_depth: usize,
    is_manual_unlock: bool,
    is_shared_read: bool,
}

#[derive(Clone, Debug)]
struct FnSpan {
    line_start: usize,
    line_end: usize,
    fn_name: String,
    code: String,
}

#[derive(Clone, Debug)]
struct EdgeWitness {
    file: String,
    hops: Vec<TraceHop>,
}

fn cpp_raii_lock_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"\b(?:std::)?(?:lock_guard|unique_lock|shared_lock)\s*(?:<[^>]+>)?\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^;{}]+)\)"#,
        )
        .expect("valid cpp raii lock regex")
    })
}

fn pthread_lock_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"\bpthread_mutex_lock\s*\(\s*([^)]+)\)"#).expect("valid pthread lock regex")
    })
}

fn pthread_unlock_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"\bpthread_mutex_unlock\s*\(\s*([^)]+)\)"#)
            .expect("valid pthread unlock regex")
    })
}

fn method_lock_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?:let\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*)?([A-Za-z_][A-Za-z0-9_.\->:\(\)&]*?)\s*\.\s*(lock|Lock|rlock|RLock|wlock|WLock|write|read|blocking_lock|acquire)\s*\(\s*\)"#,
        )
        .expect("valid method lock regex")
    })
}

fn is_plausible_lock_method(method: &str, raw_recv: &str, file_uses_rwlock: bool) -> bool {
    match method {
        "read" | "write" => {
            let rl = raw_recv.to_ascii_lowercase();
            file_uses_rwlock
                || rl.contains("lock")
                || rl.contains("rw")
                || rl.contains("mtx")
                || rl.ends_with("mu")
        }
        "acquire" => {
            let rl = raw_recv.to_ascii_lowercase();
            rl.contains("lock") || rl.contains("mutex") || rl.contains("mtx")
        }
        _ => true,
    }
}

fn method_unlock_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"([A-Za-z_][A-Za-z0-9_.\->:\(\)&]*?)\s*\.\s*(unlock|Unlock|runlock|RUnlock|release)\s*\(\s*\)"#,
        )
        .expect("valid method unlock regex")
    })
}

fn rust_drop_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"\bdrop\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)"#).expect("valid rust drop regex")
    })
}

fn call_ident_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"\b([A-Za-z_][A-Za-z0-9_]*)\s*\("#).expect("valid call regex"))
}

fn c_handle_assign_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:\([^)]+\)\s*)?(?:fopen|open|socket|accept|sqlite3_open|PQconnectdb|malloc|calloc|realloc)\s*\("#,
        )
        .expect("valid c handle regex")
    })
}

fn go_handle_assign_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:,\s*[A-Za-z_][A-Za-z0-9_]*\s*)?:?=\s*(?:os\.Open(?:File)?|sql\.Open|net\.Dial|db\.Query(?:Context)?|http\.(?:Get|Post))\s*\("#,
        )
        .expect("valid go handle regex")
    })
}

fn py_handle_assign_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:open|sqlite3\.connect|socket\.socket)\s*\("#,
        )
        .expect("valid py handle regex")
    })
}

fn jvm_handle_assign_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"\b(?:val|var|[A-Za-z_][A-Za-z0-9_<>]*)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:new\s+)?(?:FileInputStream|FileOutputStream|Socket|ServerSocket|BufferedReader|DriverManager\.getConnection)\s*\("#,
        )
        .expect("valid jvm handle regex")
    })
}

fn js_handle_assign_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"\b(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:await\s+)?(?:fs\.openSync|fs\.promises\.open|pool\.connect|mysql\.createConnection|sqlite3\.Database)\s*\("#,
        )
        .expect("valid js handle regex")
    })
}

fn norm_lock_name(raw: &str) -> String {
    // If regex captured an enclosing call like `u16::try_from(device` (unbalanced `(`),
    // strip everything up to and including the last `(` so the actual lock receiver is extracted (GAP-116).
    let raw_trimmed = raw.trim();
    let unbalanced_open = raw_trimmed.matches('(').count() > raw_trimmed.matches(')').count();
    let after_open = if unbalanced_open {
        raw_trimmed
            .rsplit_once('(')
            .map(|(_, rhs)| rhs)
            .unwrap_or(raw_trimmed)
    } else {
        raw_trimmed
    };
    let cleaned = after_open
        .trim()
        .trim_start_matches('&')
        .trim_start_matches('*')
        .trim_start_matches("mut ")
        .trim_start_matches("this->")
        .trim_start_matches("self->")
        .trim_start_matches("self.")
        .trim_start_matches("this.")
        .trim_end_matches(".clone()")
        .trim();
    // Strip outer parentheses or first argument before `,` (e.g., `m, std::adopt_lock`)
    let before_comma = cleaned.split(',').next().unwrap_or(cleaned).trim();
    before_comma
        .trim_start_matches('&')
        .trim()
        .to_ascii_lowercase()
}

fn norm_lock_name_with_owner(raw: &str, enclosing_type: Option<&str>) -> String {
    let base = norm_lock_name(raw);
    if let Some(ty) = enclosing_type
        && !ty.is_empty()
        && !base.contains('(')
        && !base.contains("::")
        && let Some((recv, field)) = base.split_once('.')
        && !recv.is_empty()
        && recv.len() <= 8
        && recv.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !field.is_empty()
    {
        return format!("{}::{}", ty.to_ascii_lowercase(), field);
    }
    base
}

fn is_ignored_stdio_lock(norm: &str) -> bool {
    let low = norm.trim_end_matches("()");
    matches!(
        low,
        "stdin" | "stdout" | "stderr" | "io::stdin" | "io::stdout" | "io::stderr"
    ) || low.ends_with(".stdin()")
        || low.ends_with(".stdout()")
        || low.ends_with(".stderr()")
}

fn count_braces_outside_strings(line: &str) -> (usize, usize) {
    let mut open = 0usize;
    let mut close = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut esc = false;
    for ch in line.chars() {
        if esc {
            esc = false;
            continue;
        }
        if (in_sq || in_dq) && ch == '\\' {
            esc = true;
            continue;
        }
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
        } else if ch == '"' && !in_sq {
            in_dq = !in_dq;
        } else if !in_sq && !in_dq {
            if ch == '{' {
                open += 1;
            } else if ch == '}' {
                close += 1;
            }
        }
    }
    (open, close)
}

fn is_control_kw(name: &str) -> bool {
    matches!(
        name,
        "if" | "for"
            | "while"
            | "switch"
            | "match"
            | "return"
            | "sizeof"
            | "catch"
            | "lock"
            | "Lock"
            | "rlock"
            | "RLock"
            | "write"
            | "read"
            | "unlock"
            | "Unlock"
            | "drop"
            | "pthread_mutex_lock"
            | "pthread_mutex_unlock"
    )
}

fn collect_functions(node: Node, src: &[u8], lang: Language, out: &mut Vec<FnSpan>, depth: usize) {
    if depth >= crate::taint::MAX_AST_WALK_DEPTH {
        return;
    }
    let k = node.kind();
    if lang == Language::Rust
        && matches!(k, "mod_item" | "function_item")
        && is_rust_test_subtree(node, src)
    {
        return;
    }

    let is_fn = matches!(
        k,
        "function_item"
            | "function_definition"
            | "function_declaration"
            | "method_declaration"
            | "method_definition"
            | "constructor_declaration"
    );
    if is_fn {
        let name = node
            .child_by_field_name("name")
            .or_else(|| {
                let mut c = node.walk();
                node.children(&mut c).find(|ch| {
                    matches!(
                        ch.kind(),
                        "identifier" | "simple_identifier" | "field_identifier"
                    )
                })
            })
            .map(|n| node_text(n, src).trim().to_string())
            .unwrap_or_else(|| format!("fn_{}", node.start_position().row + 1));
        out.push(FnSpan {
            line_start: node.start_position().row + 1,
            line_end: node.end_position().row + 1,
            fn_name: name,
            code: strip_comments(node_text(node, src)),
        });
    }

    let mut c = node.walk();
    for ch in node.children(&mut c) {
        collect_functions(ch, src, lang, out, depth + 1);
    }
}

fn find_symbol_index_for_span(symbols: &[SymbolInfo], start: usize, end: usize) -> Option<usize> {
    symbols
        .iter()
        .enumerate()
        .filter(|(_, s)| s.line_start <= start && s.line_end >= end)
        .min_by_key(|(_, s)| s.line_end.saturating_sub(s.line_start))
        .map(|(idx, _)| idx)
}

/// Strips double-quoted, backtick-quoted string literals and trailing `//` line comments
/// so lock/return patterns inside string literals (e.g. Go ruleguard rules) never trigger FPs.
fn strip_strings_and_comments(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0usize;
    let mut in_dq = false;
    let mut in_bt = false;
    while i < chars.len() {
        let c = chars[i];
        if !in_dq && !in_bt && c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            break;
        }
        if in_dq {
            if c == '\\' && i + 1 < chars.len() {
                i += 2;
                continue;
            }
            if c == '"' {
                in_dq = false;
                out.push(' ');
            }
            i += 1;
            continue;
        }
        if in_bt {
            if c == '`' {
                in_bt = false;
                out.push(' ');
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_dq = true;
            out.push(' ');
        } else if c == '`' {
            in_bt = true;
            out.push(' ');
        } else {
            out.push(c);
        }
        i += 1;
    }
    out
}

/// Runs intra-procedural concurrency/deadlock (`SMG-ENG-DEADLOCK`) and resource-leak (`SMG-ENG-LEAK`)
/// AST checks, and populates lock-ordering metadata on `SymbolInfo` for global deadlock solving.
pub fn analyze_concurrency_and_leaks(
    root: Node,
    src: &[u8],
    rel_path: &str,
    lang: Language,
    symbols: &mut [SymbolInfo],
    static_findings: &mut Vec<LocalStaticFinding>,
) {
    let full_src = std::str::from_utf8(src).unwrap_or("");
    let file_uses_async_mutex = (full_src.contains("tokio::sync::")
        && (full_src.contains("Mutex") || full_src.contains("RwLock")))
        || full_src.contains("futures::lock::")
        || full_src.contains("async_std::sync::")
        || (lang == Language::Python
            && (full_src.contains("asyncio.Lock")
                || full_src.contains("anyio.Lock")
                || full_src.contains("async with ")));
    let file_uses_sync_mutex = (full_src.contains("std::sync::")
        || full_src.contains("parking_lot::"))
        && (full_src.contains("Mutex") || full_src.contains("RwLock"));
    let file_uses_rwlock = full_src.contains("RwLock");

    let mut spans = Vec::new();
    collect_functions(root, src, lang, &mut spans, 0);

    for f in spans {
        let sym_idx = find_symbol_index_for_span(symbols, f.line_start, f.line_end);
        // Dart uses single-threaded isolates without OS mutexes (`unawaited(Service.lock())` — GAP-140).
        if lang != Language::Dart {
            analyze_function_locks(
                rel_path,
                lang,
                &f,
                file_uses_async_mutex,
                file_uses_sync_mutex,
                file_uses_rwlock,
                sym_idx.map(|i| &mut symbols[i]),
                static_findings,
            );
        }
        analyze_function_leaks(rel_path, lang, &f, static_findings);
    }
}

#[allow(clippy::too_many_arguments)]
fn analyze_function_locks(
    rel_path: &str,
    lang: Language,
    f: &FnSpan,
    file_uses_async_mutex: bool,
    file_uses_sync_mutex: bool,
    file_uses_rwlock: bool,
    mut sym_opt: Option<&mut SymbolInfo>,
    out: &mut Vec<LocalStaticFinding>,
) {
    let lines: Vec<&str> = f.code.lines().collect();
    let enclosing_type: Option<String> = sym_opt.as_ref().and_then(|s| s.enclosing_type.clone());
    let fn_has_any_unlock = f.code.contains("unlock(")
        || f.code.contains("Unlock(")
        || f.code.contains("pthread_mutex_unlock(");
    let mut depth = 0usize;
    let mut closure_depth: Option<usize> = None;
    let mut failed_lock_branch_depth: Option<usize> = None;
    let is_cpp_header = matches!(lang, Language::C | Language::Cpp)
        && (rel_path.ends_with(".h") || rel_path.ends_with(".hpp") || rel_path.ends_with(".hh"));
    let mut guards: Vec<ActiveLock> = Vec::new();
    let mut go_deferred_unlocks: HashSet<String> = HashSet::new();
    let mut branch_unlocked_for_return: HashSet<(String, usize)> = HashSet::new();

    for (idx, raw_line) in lines.iter().enumerate() {
        let ln = f.line_start + idx;
        let raw_trimmed = raw_line.trim();
        if raw_trimmed.is_empty()
            || raw_trimmed.starts_with("//")
            || raw_trimmed.starts_with("/*")
            || raw_trimmed.starts_with('*')
            || (lang == Language::Python && raw_trimmed.starts_with('#'))
        {
            continue;
        }
        let cleaned = strip_strings_and_comments(raw_trimmed);
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        let (opens, closes) = count_braces_outside_strings(trimmed);

        // If entering an `else` sibling branch (`} else {` or `else {`), pop manual locks
        // acquired purely inside the preceding `if` branch so mutually exclusive branches never pair.
        if trimmed.starts_with("} else") || trimmed.starts_with("else {") || trimmed == "else" {
            let depth_at_else = depth.saturating_sub(if trimmed.starts_with('}') { 1 } else { 0 });
            guards.retain(|g| g.scope_depth <= depth_at_else);
        }

        // Pre-apply opens if block opens on this statement (e.g. `if cond { return; }` or `{ let g = ...;`)
        let stmt_depth = depth + opens.saturating_sub(closes);
        let depth_after = (depth + opens).saturating_sub(closes);

        // Isolate sibling inline member methods inside C++ `.h`/`.hpp` class bodies (GAP-137).
        if is_cpp_header
            && idx > 0
            && depth == 1
            && opens > 0
            && trimmed.contains('(')
            && !trimmed.starts_with("if")
            && !trimmed.starts_with("for")
            && !trimmed.starts_with("while")
            && !trimmed.starts_with("switch")
            && !trimmed.starts_with("else")
            && !trimmed.starts_with("catch")
        {
            guards.clear();
            branch_unlocked_for_return.clear();
        }

        // Track nested Go/Rust closure boundaries (`func(...) {`, `go func(...) {`, `move || {`, `async move {`)
        // so inner returns, inner locks, and inner `.await` inside closures do not alias the outer function (GAP-92, GAP-95).
        if closure_depth.is_none() && idx > 0 && opens > closes {
            let is_go_closure = lang == Language::Go && trimmed.contains("func(");
            let is_rust_closure = lang == Language::Rust
                && (trimmed.contains("move ||")
                    || trimmed.contains("|| {")
                    || trimmed.contains("async move {"));
            if is_go_closure || is_rust_closure {
                closure_depth = Some(depth);
            }
        }
        if let Some(cd) = closure_depth {
            depth = depth_after;
            if depth <= cd {
                closure_depth = None;
            }
            continue;
        }
        // Skip statements inside `if (pthread_mutex_lock(&m) != 0) { return; }` failure branch (GAP-132).
        if let Some(fd) = failed_lock_branch_depth {
            depth = depth_after;
            if depth <= fd {
                failed_lock_branch_depth = None;
            }
            continue;
        }

        // Skip explicit non-blocking lock attempts (`try_lock`) or atomic C++ multi-lock (`scoped_lock`/`std::lock`)
        let is_safe_multilock = (trimmed.contains("scoped_lock") || trimmed.contains("std::lock("))
            && trimmed.contains(',');

        // 1. Track explicit Go `defer mu.Unlock()`
        if lang == Language::Go && trimmed.starts_with("defer ") {
            for cap in method_unlock_re().captures_iter(trimmed) {
                go_deferred_unlocks.insert(norm_lock_name_with_owner(
                    &cap[1],
                    enclosing_type.as_deref(),
                ));
            }
        }

        // 2. Check blocking / `.await` inside active sync lock scope
        let has_await_kw = trimmed.contains(".await")
            || trimmed.starts_with("await ")
            || trimmed.contains(" await ");
        let is_lock_acq_await = has_await_kw && trimmed.contains(".lock(");
        let is_blocking_sleep = trimmed.contains("thread::sleep(")
            || trimmed.contains("sleep_for(")
            || trimmed.contains("usleep(");

        // Rust `std::mem::forget(guard)` while holding lock -> permanent deadlock
        if lang == Language::Rust && trimmed.contains("mem::forget(") {
            for g in &guards {
                if let Some(gv) = &g.guard_var
                    && trimmed.contains(&format!("forget({})", gv))
                {
                    out.push(make_phase9_finding(
                        "SMG-ENG-DEADLOCK",
                        "CRITICAL",
                        format!(
                            "`mem::forget({})` leaks mutex guard `{}` permanently in `{}`",
                            gv, g.norm_name, f.fn_name
                        ),
                        rel_path,
                        ln,
                        &f.fn_name,
                        SinkKind::ConcurrencyHazard,
                        GuardKind::LockOrdering,
                        Confidence::Confirmed,
                        "Drop the mutex guard instead of calling `std::mem::forget` on it.",
                    ));
                }
            }
        }

        // Python blocking HTTP/sleep calls inside `async def` stall the event loop
        if lang == Language::Python
            && f.code.trim_start().starts_with("async def ")
            && (trimmed.contains("time.sleep(")
                || trimmed.contains("requests.get(")
                || trimmed.contains("requests.post(")
                || trimmed.contains("urllib.request.urlopen("))
        {
            out.push(make_phase9_finding(
                "SMG-ENG-DEADLOCK",
                "MEDIUM",
                format!(
                    "Blocking call `{}` inside Python `async def {}` stalls asyncio event loop",
                    trimmed.split('(').next().unwrap_or(trimmed),
                    f.fn_name
                ),
                rel_path,
                ln,
                &f.fn_name,
                SinkKind::ConcurrencyHazard,
                GuardKind::LockOrdering,
                Confidence::Heuristic,
                "Use non-blocking async equivalents (`await asyncio.sleep(...)` or `httpx.AsyncClient`).",
            ));
        }

        if (has_await_kw && !is_lock_acq_await) || is_blocking_sleep {
            let sync_mutex_hazard =
                !file_uses_async_mutex || file_uses_sync_mutex || is_blocking_sleep;
            if sync_mutex_hazard
                && !guards.is_empty()
                && !(has_await_kw && matches!(lang, Language::C | Language::Cpp))
            {
                let held_names: Vec<&str> = guards.iter().map(|g| g.norm_name.as_str()).collect();
                let sync_confirmed =
                    (!file_uses_async_mutex && file_uses_sync_mutex) || is_blocking_sleep;
                out.push(make_phase9_finding(
                    "SMG-ENG-DEADLOCK",
                    "HIGH",
                    format!(
                        "Mutex/lock `{}` held across `{}` inside `{}` (executor/thread deadlock risk)",
                        held_names.join(", "),
                        if has_await_kw { ".await" } else { "blocking sleep" },
                        f.fn_name
                    ),
                    rel_path,
                    ln,
                    &f.fn_name,
                    SinkKind::ConcurrencyHazard,
                    GuardKind::LockOrdering,
                    if sync_confirmed || !file_uses_async_mutex {
                        Confidence::Confirmed
                    } else {
                        Confidence::Heuristic
                    },
                    "Drop or scope the synchronous mutex guard `{ let _g = m.lock(); ... }` before `.await` or blocking calls, or switch to an async-aware mutex.",
                ));
            }
        }

        // 3. Handle unlocks / explicit drops BEFORE early-return check and new acquisitions on same line
        for cap in rust_drop_re().captures_iter(trimmed) {
            let var = cap[1].trim();
            guards.retain(|g| g.guard_var.as_deref() != Some(var));
        }
        for cap in pthread_unlock_re().captures_iter(trimmed) {
            let norm = norm_lock_name(&cap[1]);
            guards.retain(|g| g.norm_name != norm);
        }
        if !trimmed.starts_with("defer ") {
            let block_exits_soon = (idx..=(idx + 2).min(lines.len().saturating_sub(1)))
                .take_while(|&k| k == idx || !lines[k].trim().starts_with('}'))
                .any(|k| {
                    let t = lines[k].trim();
                    t.starts_with("return ")
                        || t == "return"
                        || t == "return;"
                        || t.contains(" return ")
                        || t.starts_with("continue")
                        || t.starts_with("break")
                        || t.starts_with("goto ")
                });
            for cap in method_unlock_re().captures_iter(trimmed) {
                let norm = norm_lock_name_with_owner(&cap[1], enclosing_type.as_deref());
                let is_inner_early_exit = block_exits_soon
                    && guards
                        .iter()
                        .any(|g| g.norm_name == norm && stmt_depth > g.scope_depth);
                if is_inner_early_exit {
                    branch_unlocked_for_return.insert((norm, stmt_depth));
                } else {
                    guards.retain(|g| g.norm_name != norm);
                }
            }
        }

        // Mutually-exclusive Go/C/C++ `switch` `case` / `default:` branches reset locks
        // acquired inside the previous case so sibling cases do not falsely look like self-deadlocks.
        if (trimmed.starts_with("case ") || trimmed.starts_with("default:"))
            && matches!(lang, Language::Go | Language::C | Language::Cpp)
        {
            guards.retain(|g| g.scope_depth < stmt_depth);
        }

        // 4. Check manual lock left un-unlocked on early return path (`C` / `C++` / `Go`)
        let is_inline_single_line_closure =
            (trimmed.contains("func(") || trimmed.contains("](")) && opens > 0 && opens == closes;
        let is_locked_handoff_return = low.contains("_locked(") || low.contains("locked(");
        let is_return_stmt = !is_inline_single_line_closure
            && !is_locked_handoff_return
            && (trimmed.starts_with("return ")
                || trimmed == "return;"
                || trimmed == "return"
                || trimmed.contains(" return "));
        if is_return_stmt && idx > 0 && idx + 1 < lines.len() {
            let fn_preceding_low = lines[..idx].join("\n").to_ascii_lowercase();
            for g in &guards {
                let unlocked_in_branch = branch_unlocked_for_return
                    .iter()
                    .any(|(n, d)| n == &g.norm_name && *d <= stmt_depth);
                // C++ temporary unlock-then-relock pattern (`mutex_.Unlock(); ...; mutex_.Lock(); return s;`):
                // caller holds the lock on entry and expects it re-acquired on exit.
                let is_temp_unlock_relock = matches!(lang, Language::C | Language::Cpp)
                    && idx + 2 >= lines.len()
                    && (fn_preceding_low.contains(".unlock()")
                        || fn_preceding_low.contains("->unlock()"));
                // Go/C++ lock-returning helper ownership transfer (`state.Lock(); ... return state, nil` — GAP-200)
                let is_lock_returning_helper = !g.norm_name.contains("::")
                    && trimmed.starts_with(&format!("return {}", g.norm_name))
                    && !trimmed.to_ascii_lowercase().contains("err");
                if g.is_manual_unlock
                    && fn_has_any_unlock
                    && !unlocked_in_branch
                    && !is_temp_unlock_relock
                    && !is_lock_returning_helper
                    && !(lang == Language::Go && go_deferred_unlocks.contains(&g.norm_name))
                {
                    out.push(make_phase9_finding(
                        "SMG-ENG-DEADLOCK",
                        "HIGH",
                        format!(
                            "Lock `{}` acquired at line {} is not released before early `return` in `{}`",
                            g.norm_name, g.line, f.fn_name
                        ),
                        rel_path,
                        ln,
                        &f.fn_name,
                        SinkKind::ConcurrencyHazard,
                        GuardKind::LockOrdering,
                        Confidence::Confirmed,
                        "Use RAII guards (`std::lock_guard`/`std::unique_lock`), `defer mu.Unlock()`, or release the mutex cleanly on every error-return path.",
                    ));
                }
            }
        }

        // 5. Record calls made while locks are held (for cross-function lock-order graph)
        if !guards.is_empty()
            && let Some(sym) = sym_opt.as_deref_mut()
        {
            for cap in call_ident_re().captures_iter(trimmed) {
                let callee = &cap[1];
                if !is_control_kw(callee) && callee != f.fn_name {
                    for g in &guards {
                        let unlocked_in_branch = branch_unlocked_for_return
                            .iter()
                            .any(|(n, d)| n == &g.norm_name && *d <= stmt_depth);
                        if unlocked_in_branch {
                            continue;
                        }
                        sym.locks_held_calls.push(LockHeldCall {
                            lock_name: g.norm_name.clone(),
                            callee: callee.to_string(),
                            line: ln,
                        });
                    }
                }
            }
        }

        // 6. Detect newly acquired locks on this line
        let mut newly_acquired: Vec<ActiveLock> = Vec::new();
        if !is_safe_multilock && !low.contains("try_lock") && !low.contains("std::try_to_lock") {
            for cap in cpp_raii_lock_re().captures_iter(trimmed) {
                let norm = norm_lock_name_with_owner(&cap[2], enclosing_type.as_deref());
                if !norm.is_empty() && !is_ignored_stdio_lock(&norm) {
                    newly_acquired.push(ActiveLock {
                        norm_name: norm,
                        guard_var: Some(cap[1].trim().to_string()),
                        line: ln,
                        scope_depth: stmt_depth,
                        is_manual_unlock: false,
                        is_shared_read: trimmed.contains("shared_lock"),
                    });
                }
            }
            for cap in pthread_lock_re().captures_iter(trimmed) {
                let norm = norm_lock_name_with_owner(&cap[1], enclosing_type.as_deref());
                if !norm.is_empty() && !is_ignored_stdio_lock(&norm) {
                    let is_err_check_if = (trimmed.starts_with("if ")
                        || trimmed.starts_with("if("))
                        && (trimmed.contains("!= 0") || trimmed.contains("< 0"));
                    if is_err_check_if && opens > closes {
                        failed_lock_branch_depth = Some(depth);
                    }
                    newly_acquired.push(ActiveLock {
                        norm_name: norm,
                        guard_var: None,
                        line: ln,
                        scope_depth: if is_err_check_if { depth } else { stmt_depth },
                        is_manual_unlock: true,
                        is_shared_read: false,
                    });
                }
            }
            for cap in method_lock_re().captures_iter(trimmed) {
                // Skip async-aware lock acquisitions (Rust `tokio::sync::Mutex::lock().await`,
                // Python `async with lock:` / `await lock.acquire()`) — these are designed to be held across await.
                if (lang == Language::Rust && trimmed.contains(".await"))
                    || (lang == Language::Python
                        && (trimmed.starts_with("async with ") || trimmed.contains("await ")))
                {
                    continue;
                }
                let raw_recv = &cap[2];
                let method_name = &cap[3];
                // Python `asyncio.Lock()` / `threading.Lock()` / `threading.RLock()` are constructors, not acquisitions (GAP-127).
                if lang == Language::Python && matches!(method_name, "Lock" | "RLock") {
                    continue;
                }
                // C++ `std::mutex::lock()` returns void; any `.lock()` whose return value is used is `std::weak_ptr::lock()` (GAP-111).
                // Audit F2C-03: Match `->` only AFTER `lock()` (`.lock()->` / `->lock()->`) so pointer-accessed
                // mutexes like `this->mu.lock()` or `state->mu.lock()` are never discarded.
                if lang == Language::Cpp
                    && method_name == "lock"
                    && (trimmed.contains('=')
                        || trimmed.starts_with("if ")
                        || trimmed.starts_with("if(")
                        || trimmed.starts_with("return ")
                        || trimmed.contains(".lock()->")
                        || trimmed.contains("->lock()->"))
                {
                    continue;
                }
                let guard_var = cap.get(1).map(|m| m.as_str().to_string());
                // Skip Rust temporary lock guards dropped at statement/condition end:
                // `let _ = mu.lock()`, `if self.x.read().unwrap().is_empty()`, `*mu.lock().unwrap()`, `let v = *mu.lock().unwrap();` (GAP-125).
                let is_rust_temp_guard = lang == Language::Rust
                    && (guard_var.is_none()
                        || guard_var.as_deref() == Some("_")
                        || trimmed.contains(&format!("*{}", raw_recv))
                        || trimmed.contains("= *")
                        || trimmed.ends_with(".len();")
                        || trimmed.ends_with(".is_empty();")
                        || trimmed.ends_with(".clone();")
                        || trimmed.ends_with(".copied();"));
                if is_rust_temp_guard {
                    let norm = norm_lock_name_with_owner(raw_recv, enclosing_type.as_deref());
                    if !norm.is_empty()
                        && !is_ignored_stdio_lock(&norm)
                        && let Some(sym) = sym_opt.as_deref_mut()
                    {
                        sym.locks_acquired.push((norm, ln));
                    }
                    continue;
                }
                // Avoid matching unlock/deadlock/block calls or non-lock stream `.read()`/`.write()` accidentally
                if raw_recv.ends_with(".unlock")
                    || !is_plausible_lock_method(method_name, raw_recv, file_uses_rwlock)
                {
                    continue;
                }
                let norm = norm_lock_name_with_owner(raw_recv, enclosing_type.as_deref());
                if !norm.is_empty() && !is_ignored_stdio_lock(&norm) {
                    // GAP-211: C++ temporary RAII lock holder (`*(g_lua.lock())` passed inline to a call)
                    // unlocks automatically at the end of the full-expression (`;`).
                    let is_cpp_temp_raii_lock = matches!(lang, Language::Cpp)
                        && guard_var.is_none()
                        && (trimmed.contains(&format!("*({norm}.lock())"))
                            || trimmed.contains(&format!("({norm}.lock())")));
                    if is_cpp_temp_raii_lock {
                        continue;
                    }
                    let manual = matches!(lang, Language::C | Language::Cpp | Language::Go)
                        && guard_var.is_none();
                    let is_shared_read = matches!(method_name, "rlock" | "RLock" | "read");
                    newly_acquired.push(ActiveLock {
                        norm_name: norm,
                        guard_var,
                        line: ln,
                        scope_depth: stmt_depth,
                        is_manual_unlock: manual,
                        is_shared_read,
                    });
                }
            }
        }

        for acq in newly_acquired {
            if let Some(sym) = sym_opt.as_deref_mut()
                && !sym.locks_acquired.iter().any(|(n, _)| n == &acq.norm_name)
            {
                sym.locks_acquired.push((acq.norm_name.clone(), ln));
            }
            // Same-lock re-entry while already held -> self-deadlock (skip shared read->read RLock)
            if guards
                .iter()
                .any(|g| g.norm_name == acq.norm_name && !(g.is_shared_read && acq.is_shared_read))
            {
                out.push(make_phase9_finding(
                    "SMG-ENG-DEADLOCK",
                    "HIGH",
                    format!(
                        "Non-reentrant lock `{}` acquired twice in `{}` (self-deadlock)",
                        acq.norm_name, f.fn_name
                    ),
                    rel_path,
                    ln,
                    &f.fn_name,
                    SinkKind::ConcurrencyHazard,
                    GuardKind::LockOrdering,
                    Confidence::Confirmed,
                    "Release the existing lock guard before reacquiring the same mutex or refactor inner helper to take a guard reference.",
                ));
            } else {
                // Record nested ordered pairs (prev -> new) for global A->B vs B->A cycle solver
                // Skip pure shared-read pairs (`RLock -> RLock`).
                if let Some(sym) = sym_opt.as_deref_mut() {
                    for held in &guards {
                        if held.norm_name != acq.norm_name
                            && !(held.is_shared_read && acq.is_shared_read)
                        {
                            sym.lock_pairs.push(LockOrderEdge {
                                first: held.norm_name.clone(),
                                second: acq.norm_name.clone(),
                                line: ln,
                            });
                        }
                    }
                }
                guards.push(acq);
            }
        }

        // 7. Pop RAII/block-scoped guards whose brace scope exited on this line (or single-line `{ ... }` blocks)
        let single_line_block = opens > 0 && opens == closes && stmt_depth == depth_after;
        depth = depth_after;
        branch_unlocked_for_return.retain(|(_, d)| *d <= depth);
        guards.retain(|g| {
            if g.is_manual_unlock {
                !(is_return_stmt && g.scope_depth > depth)
            } else if single_line_block {
                g.scope_depth < depth
            } else {
                g.scope_depth <= depth
            }
        });
    }
}

fn is_generic_short_lock_name(name: &str) -> bool {
    let base_generic = matches!(
        name,
        "m" | "mu"
            | "mtx"
            | "lock"
            | "mutex"
            | "rw"
            | "rwlock"
            | "guard"
            | "l"
            | "s"
            | "state"
            | "statelock"
            | "data"
            | "cache"
            | "inner"
            | "store"
            | "pool"
    );
    if base_generic {
        return true;
    }
    if !name.contains("::")
        && let Some((recv, leaf)) = name.split_once('.')
        && !recv.is_empty()
        && recv.len() <= 3
        && matches!(
            leaf,
            "m" | "mu" | "mtx" | "lock" | "mutex" | "rw" | "rwlock" | "l" | "statelock"
        )
    {
        return true;
    }
    false
}

fn scopes_compatible(
    a_edge: &EdgeWitness,
    b_edge: &EdgeWitness,
    lock_a: &str,
    lock_b: &str,
) -> bool {
    if a_edge.file == b_edge.file {
        return true;
    }
    let ext_a = std::path::Path::new(&a_edge.file)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    let ext_b = std::path::Path::new(&b_edge.file)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    let same_lang_family = ext_a == ext_b
        || (matches!(ext_a, "c" | "h" | "cc" | "cpp" | "cxx" | "hpp")
            && matches!(ext_b, "c" | "h" | "cc" | "cpp" | "cxx" | "hpp"));
    if !same_lang_family
        || lock_a.len() < 4
        || lock_b.len() < 4
        || is_generic_short_lock_name(lock_a)
        || is_generic_short_lock_name(lock_b)
    {
        return false;
    }
    if ext_a == "go" && ext_b == "go" {
        let dir_a = a_edge.file.rsplit_once('/').map(|x| x.0).unwrap_or("");
        let dir_b = b_edge.file.rsplit_once('/').map(|x| x.0).unwrap_or("");
        // GAP-199: Two different Go directories are distinct packages (e.g. `gcpkms.Plugin` vs `awskms.Plugin`).
        if dir_a != dir_b {
            return false;
        }
        // GAP-218: Two different files in the same Go package with distinct concrete transport struct prefixes
        // (`sseServerConn` vs `streamableServerConn`) should not collide via generic helper names.
        if let (Some((ta, _)), Some((tb, _))) = (lock_a.split_once("::"), lock_b.split_once("::"))
            && ta != tb
            && (ta.ends_with("conn") && tb.ends_with("conn"))
        {
            return false;
        }
        return true;
    }
    true
}

/// Global Cross-Function Lock-Order Inversion Solver (`A -> B` and `B -> A` deadlock cycles).
pub fn solve_cross_function_deadlocks(
    graph: &DiGraph<SymbolInfo, ()>,
    arena: &crate::arena::SymbolArena,
    resolved_callee_map: &HashMap<(usize, crate::arena::SymbolId), Vec<NodeIndex>>,
) -> Vec<LatticeFinding> {
    let n = graph.node_count();
    if n == 0 {
        return Vec::new();
    }

    // 1. Precompute direct & shallow-transitive locks acquired by every symbol (depth <= 3)
    let mut reachable_locks: Vec<Vec<(String, TraceHop)>> = vec![Vec::new(); n];
    for u in graph.node_indices() {
        let mut q: VecDeque<(NodeIndex, usize)> = VecDeque::new();
        let mut visited: HashSet<usize> = HashSet::new();
        visited.insert(u.index());
        q.push_back((u, 0));

        let mut collected: Vec<(String, TraceHop)> = Vec::new();
        while let Some((cur, depth)) = q.pop_front() {
            let cur_sym = &graph[cur];
            for (lock_name, ln) in &cur_sym.locks_acquired {
                if !collected.iter().any(|(name, _)| name == lock_name) {
                    collected.push((
                        lock_name.clone(),
                        TraceHop {
                            file: cur_sym.rel_path.clone(),
                            symbol: cur_sym.name.clone(),
                            line: *ln,
                        },
                    ));
                }
            }
            if depth >= 3 {
                continue;
            }
            for callee in &cur_sym.calls {
                if let Some(cid) = arena.get(callee)
                    && let Some(nexts) = resolved_callee_map.get(&(cur.index(), cid))
                {
                    for &nx in nexts {
                        if visited.insert(nx.index()) && visited.len() <= 128 {
                            q.push_back((nx, depth + 1));
                        }
                    }
                }
            }
        }
        reachable_locks[u.index()] = collected;
    }

    // 2. Collect all lock-order edges `lock_a -> lock_b` with exact witness trace hops
    let mut order_edges: HashMap<(String, String), EdgeWitness> = HashMap::new();
    for u in graph.node_indices() {
        let sym = &graph[u];
        for lp in &sym.lock_pairs {
            order_edges
                .entry((lp.first.clone(), lp.second.clone()))
                .or_insert_with(|| EdgeWitness {
                    file: sym.rel_path.clone(),
                    hops: vec![TraceHop {
                        file: sym.rel_path.clone(),
                        symbol: sym.name.clone(),
                        line: lp.line,
                    }],
                });
        }
        for lhc in &sym.locks_held_calls {
            if let Some(cid) = arena.get(&lhc.callee)
                && let Some(callees) = resolved_callee_map.get(&(u.index(), cid))
            {
                for &v in callees {
                    for (lock_b, hop_b) in &reachable_locks[v.index()] {
                        if &lhc.lock_name != lock_b {
                            order_edges
                                .entry((lhc.lock_name.clone(), lock_b.clone()))
                                .or_insert_with(|| EdgeWitness {
                                    file: sym.rel_path.clone(),
                                    hops: vec![
                                        TraceHop {
                                            file: sym.rel_path.clone(),
                                            symbol: sym.name.clone(),
                                            line: lhc.line,
                                        },
                                        hop_b.clone(),
                                    ],
                                });
                        }
                    }
                }
            }
        }
    }

    // 3. Detect `A -> B -> A` (2-cycle) and `A -> B -> C -> A` (3-cycle) lock-order inversions deterministically
    let mut findings = Vec::new();
    let mut seen_pairs: HashSet<(String, String)> = HashSet::new();
    let mut seen_triples: HashSet<(String, String, String)> = HashSet::new();
    let mut outgoing: HashMap<&str, Vec<(&str, &EdgeWitness)>> = HashMap::new();
    for ((from, to), witness) in &order_edges {
        outgoing
            .entry(from.as_str())
            .or_default()
            .push((to.as_str(), witness));
    }

    for ((a, b), raw_ab) in &order_edges {
        if let Some(raw_ba) = order_edges.get(&(b.clone(), a.clone())) {
            let (lock_a, lock_b, edge_ab, edge_ba) = if a <= b {
                (a, b, raw_ab, raw_ba)
            } else {
                (b, a, raw_ba, raw_ab)
            };
            if !seen_pairs.insert((lock_a.clone(), lock_b.clone())) {
                continue;
            }
            if !scopes_compatible(edge_ab, edge_ba, lock_a, lock_b) {
                continue;
            }
            let first_hop = edge_ab.hops.first().cloned().unwrap_or(TraceHop {
                file: edge_ab.file.clone(),
                symbol: "unknown".into(),
                line: 1,
            });
            let mut witness = edge_ab.hops.clone();
            for h in &edge_ba.hops {
                if !witness
                    .iter()
                    .any(|w| w.file == h.file && w.symbol == h.symbol && w.line == h.line)
                {
                    witness.push(h.clone());
                }
            }
            let conflict_site = edge_ba
                .hops
                .first()
                .map(|h| format!("{}:{} ({}:{})", h.symbol, h.line, h.file, h.line))
                .unwrap_or_default();
            findings.push(LatticeFinding {
                id: String::new(),
                rule_id: "SMG-ENG-DEADLOCK".into(),
                severity: "CRITICAL".into(),
                title: format!(
                    "Lock-order inversion deadlock: `{}` -> `{}` vs `{}` -> `{}` (conflict in {})",
                    lock_a, lock_b, lock_b, lock_a, conflict_site
                ),
                file: first_hop.file.clone(),
                line: first_hop.line,
                status: "SUSPECT_UNGUARDED".into(),
                confidence: Confidence::Confirmed,
                entry_route: format!("LOCK {}<->{}", lock_a, lock_b),
                sink_kind: SinkKind::ConcurrencyHazard,
                missing_guard: GuardKind::LockOrdering,
                witness_path: witness,
                remediation: "Enforce a single canonical lock acquisition hierarchy (`std::scoped_lock(a, b)`, consistent global ordering) across all call paths.".into(),
                proof_reasons: vec!["LockOrderInversionCycle".into(), "U32SymbolArena".into()],
            });
        }
        if let Some(next_edges) = outgoing.get(b.as_str()) {
            for &(c_str, raw_bc) in next_edges {
                if c_str == a.as_str() || c_str == b.as_str() {
                    continue;
                }
                let c = c_str.to_string();
                if let Some(raw_ca) = order_edges.get(&(c.clone(), a.clone())) {
                    if !scopes_compatible(raw_ab, raw_bc, a, b)
                        || !scopes_compatible(raw_bc, raw_ca, b, &c)
                    {
                        continue;
                    }
                    let mut triple = [a.clone(), b.clone(), c.clone()];
                    triple.sort();
                    if !seen_triples.insert((
                        triple[0].clone(),
                        triple[1].clone(),
                        triple[2].clone(),
                    )) {
                        continue;
                    }
                    let first_hop = raw_ab.hops.first().cloned().unwrap_or(TraceHop {
                        file: raw_ab.file.clone(),
                        symbol: "unknown".into(),
                        line: 1,
                    });
                    // Prevent combinatorial 3-way cycle explosion on dense package lock graphs
                    // (e.g. nats-server emitting 2,800+ permutations on the same line): emit at
                    // most 1 representative 3-way cycle per (file, line).
                    if findings.iter().any(|f| {
                        f.rule_id == "SMG-ENG-DEADLOCK"
                            && f.file == first_hop.file
                            && f.line == first_hop.line
                    }) {
                        continue;
                    }
                    let mut witness = raw_ab.hops.clone();
                    for h in raw_bc.hops.iter().chain(raw_ca.hops.iter()) {
                        if !witness
                            .iter()
                            .any(|w| w.file == h.file && w.symbol == h.symbol && w.line == h.line)
                        {
                            witness.push(h.clone());
                        }
                    }
                    findings.push(LatticeFinding {
                        id: String::new(),
                        rule_id: "SMG-ENG-DEADLOCK".into(),
                        severity: "CRITICAL".into(),
                        title: format!(
                            "3-way lock-order cycle deadlock: `{}` -> `{}` -> `{}` -> `{}`",
                            a, b, c, a
                        ),
                        file: first_hop.file.clone(),
                        line: first_hop.line,
                        status: "SUSPECT_UNGUARDED".into(),
                        confidence: Confidence::Confirmed,
                        entry_route: format!("LOCK {}->{}->{}", a, b, c),
                        sink_kind: SinkKind::ConcurrencyHazard,
                        missing_guard: GuardKind::LockOrdering,
                        witness_path: witness,
                        remediation: "Enforce a single canonical lock acquisition hierarchy (`std::scoped_lock`, consistent global ordering) across all call paths.".into(),
                        proof_reasons: vec!["LockOrder3Cycle".into(), "U32SymbolArena".into()],
                    });
                }
            }
        }
    }
    findings.sort_by(|x, y| {
        x.entry_route
            .cmp(&y.entry_route)
            .then_with(|| x.file.cmp(&y.file))
            .then_with(|| x.line.cmp(&y.line))
    });
    findings
}

fn is_handle_null_err_guard(line: &str, var: &str) -> bool {
    let low = line.to_ascii_lowercase();
    let low_ns: String = low.chars().filter(|c| !c.is_whitespace()).collect();
    let vlow = var.to_ascii_lowercase();
    (low_ns.contains(&format!("!{vlow}"))
        || low_ns.contains(&format!("{vlow}==null"))
        || low_ns.contains(&format!("{vlow}==nullptr"))
        || low_ns.contains(&format!("{vlow}==0"))
        || low_ns.contains(&format!("{vlow}<0"))
        || low_ns.contains(&format!("{vlow}<=-1"))
        || low_ns.contains(&format!("{vlow}==-1"))
        || low.contains(&format!("{} == pginvalid_socket", vlow))
        || low.contains(&format!("{} == invalid_socket", vlow))
        || low.contains(&format!("{} == invalid_handle_value", vlow))
        || low.contains(&format!("{} == none", vlow))
        || low.contains("err != nil")
        || low.contains("err != null"))
        && (low.contains("return")
            || low.contains("throw")
            || low.contains("raise")
            || low.contains("goto"))
}

fn extract_raw_handle_var(lang: Language, trimmed: &str) -> Option<&str> {
    if matches!(lang, Language::C | Language::Cpp) {
        if trimmed.contains("unique_ptr")
            || trimmed.contains("shared_ptr")
            || trimmed.contains("make_unique")
            || trimmed.contains("make_shared")
            || trimmed.contains("_cleanup_")
            || trimmed.contains("cleanup(")
            || trimmed.contains(".socket(")
            || trimmed.contains("->socket(")
            || trimmed.contains("::socket(")
            || trimmed.contains("socket().")
        {
            return None;
        }
        return c_handle_assign_re()
            .captures(trimmed)
            .and_then(|c| c.get(1).map(|m| m.as_str()));
    }
    if lang == Language::Go {
        return go_handle_assign_re()
            .captures(trimmed)
            .and_then(|c| c.get(1).map(|m| m.as_str()));
    }
    if lang == Language::Python {
        if trimmed.starts_with("with ") {
            return None;
        }
        return py_handle_assign_re()
            .captures(trimmed)
            .and_then(|c| c.get(1).map(|m| m.as_str()));
    }
    if matches!(lang, Language::Java | Language::Kotlin) {
        if trimmed.contains("try (") || trimmed.contains("try(") || trimmed.contains(".use {") {
            return None;
        }
        return jvm_handle_assign_re()
            .captures(trimmed)
            .and_then(|c| c.get(1).map(|m| m.as_str()));
    }
    if matches!(lang, Language::TypeScript | Language::JavaScript) {
        return js_handle_assign_re()
            .captures(trimmed)
            .and_then(|c| c.get(1).map(|m| m.as_str()));
    }
    None
}

fn analyze_function_leaks(
    rel_path: &str,
    lang: Language,
    f: &FnSpan,
    out: &mut Vec<LocalStaticFinding>,
) {
    // Rust relies on `Drop` RAII handles cleanly; skip Rust here to avoid false positives.
    if lang == Language::Rust {
        return;
    }

    let lines: Vec<&str> = f.code.lines().collect();
    for (idx, raw_line) in lines.iter().enumerate() {
        let trimmed = raw_line.trim();
        let Some(var) = extract_raw_handle_var(lang, trimmed) else {
            continue;
        };
        if var == "_" || var.len() > 40 {
            continue;
        }
        // Skip Java `try-with-resources` (`try (OutputStream os = ...)`) which auto-closes
        if lang == Language::Java {
            let prev_window = lines[idx.saturating_sub(3)..=idx].join(" ");
            if prev_window.contains("try (") || prev_window.contains("try(") {
                continue;
            }
        }
        // Skip C/C++ struct-field ownership (`traces->fd = open(...)`) or global/static ALL_CAPS handles
        if matches!(lang, Language::C | Language::Cpp) {
            let lhs = trimmed.split('=').next().unwrap_or("");
            if lhs.contains("->")
                || lhs.contains('.')
                || (var.len() >= 4
                    && var
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
            {
                continue;
            }
        }
        let acq_line = f.line_start + idx;

        // Check tail of function after acquisition (bounded to 400 lines to prevent O(N^2) on huge C files — Wave-2 GAP-131)
        let rest_lines = &lines[idx + 1..(idx + 1 + 400).min(lines.len())];
        let rest_joined = rest_lines.join("\n");
        let rest_low = rest_joined.to_ascii_lowercase();
        let var_low = var.to_ascii_lowercase();

        // Ownership transfer check: returning handle or storing it in struct/field -> SAFE (GAP-134)
        let go_struct_field_transfer = lang == Language::Go
            && rest_low.contains("return ")
            && rest_lines.iter().any(|l| {
                let lt = l.trim();
                lt.contains(&format!(": {},", var))
                    || lt.contains(&format!(": {}}}", var))
                    || lt.ends_with(&format!(": {}", var))
            });
        if go_struct_field_transfer
            || rest_lines.iter().any(|l| {
                let lt = l.trim();
                (lt.starts_with("return ")
                    && lt
                        .split(|c: char| !c.is_alphanumeric() && c != '_')
                        .any(|tok| tok == var))
                    || lt.contains(&format!("->{} =", var))
                    || lt.contains(&format!("= {};", var))
                    || lt.contains(&format!("this.{} =", var))
                    || lt.contains(&format!("self.{} =", var))
            })
        {
            continue;
        }

        // Language-specific RAII / guaranteed cleanup guards -> SAFE
        if lang == Language::Go
            && (rest_low.contains(&format!("defer {}.close(", var_low))
                || rest_low.contains(&format!("defer {}.body.close(", var_low))
                || (rest_low.contains("defer func(")
                    && rest_low.contains(&format!("{}.close(", var_low))))
        {
            continue;
        }
        if matches!(lang, Language::C | Language::Cpp)
            && (rest_low.contains("unique_ptr<") || rest_low.contains("shared_ptr<"))
            && rest_low.contains(&format!("({}", var_low))
        {
            continue;
        }
        if matches!(
            lang,
            Language::Python
                | Language::Java
                | Language::Kotlin
                | Language::TypeScript
                | Language::JavaScript
        ) && (rest_low.contains("finally:") || rest_low.contains("finally {"))
            && (rest_low.contains(&format!("{}.close(", var_low))
                || rest_low.contains(&format!("{}.body.close(", var_low))
                || rest_low.contains("release(")
                || rest_low.contains("closesync("))
        {
            continue;
        }
        if lang == Language::Kotlin && rest_low.contains(&format!("{}.use ", var_low)) {
            continue;
        }

        let close_idx = rest_lines.iter().position(|l| {
            let ll = l.to_ascii_lowercase().replace(" (", "(");
            (ll.contains(&format!("fclose({})", var_low))
                || ll.contains(&format!("close({})", var_low))
                || ll.contains(&format!("closesocket({})", var_low))
                || ll.contains(&format!("sqlite3_close({})", var_low))
                || ll.contains(&format!("pqfinish({})", var_low))
                || ll.contains(&format!("free({})", var_low))
                || ll.contains(&format!("{}.close(", var_low))
                || ll.contains(&format!("{}.body.close(", var_low))
                || ll.contains(&format!("{}.release(", var_low))
                || ll.contains(&format!("fs.closesync({})", var_low)))
                && !ll.trim_start().starts_with("if ")
        });

        // If closed at tail/happy path, check whether any early return/throw runs BEFORE close_idx!
        if let Some(cidx) = close_idx {
            let trimmed_ns: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
            let is_negated_open_guard = trimmed_ns.starts_with(&format!("if(!({var}="))
                || trimmed_ns.starts_with(&format!("if(!{var}="));
            let mut in_open_err_check = is_negated_open_guard
                || ((trimmed.starts_with("while ")
                    || trimmed.starts_with("while(")
                    || trimmed.starts_with("if ")
                    || trimmed.starts_with("if("))
                    && (trimmed.contains("== -1")
                        || trimmed.contains("< 0")
                        || trimmed.contains("== NULL")
                        || trimmed.contains("== nullptr")
                        || trimmed.contains("PGINVALID_SOCKET")
                        || trimmed.contains("INVALID_SOCKET")
                        || trimmed.contains("err != nil")));
            let mut open_err_single_stmt = in_open_err_check && !trimmed.contains('{');
            for (r_off, rl) in rest_lines[..cidx].iter().enumerate() {
                let rt = rl.trim();
                if r_off <= 8 && is_handle_null_err_guard(rt, var) {
                    continue;
                }
                let rt_ns: String = rt.chars().filter(|c| !c.is_whitespace()).collect();
                if r_off <= 8
                    && (rt_ns.contains(&format!("!{var}"))
                        || rt_ns.contains(&format!("{var}==NULL"))
                        || rt_ns.contains(&format!("{var}==nullptr"))
                        || rt_ns.contains(&format!("{var}==0"))
                        || rt_ns.contains(&format!("{var}<0"))
                        || rt_ns.contains(&format!("{var}==-1"))
                        || rt.contains("PGINVALID_SOCKET")
                        || rt.contains("INVALID_SOCKET")
                        || rt.contains("INVALID_HANDLE_VALUE")
                        || rt.contains("err != nil"))
                {
                    in_open_err_check = true;
                    open_err_single_stmt = !rt.contains('{');
                    continue;
                }
                if in_open_err_check {
                    if rt == "}"
                        || rt.starts_with("} else")
                        || (open_err_single_stmt && rt.ends_with(';'))
                    {
                        in_open_err_check = false;
                        open_err_single_stmt = false;
                    }
                    continue;
                }
                let r_low = rt.to_ascii_lowercase();
                // GAP-226 & GAP-252: C success-path ownership transfer right before an error-cleanup
                // `fail:`/`err:`/`cleanup:` label (`*context = mycontext; return TSS2_RC_SUCCESS;`) is NOT a leak.
                let is_out_param_transfer = rest_lines[..r_off].iter().any(|pl| {
                    let pt = pl.trim();
                    pt.starts_with('*') && pt.contains('=') && pt.contains(var)
                });
                let is_success_return_before_fail_label = (r_low.starts_with("return error_ok")
                    || r_low == "return 0;"
                    || r_low == "return true;"
                    || (r_low.starts_with("return ")
                        && (r_low.contains("_success") || r_low.contains("_ok"))))
                    && rest_lines[r_off + 1..cidx].iter().any(|fl| {
                        let flt = fl.trim().to_ascii_lowercase();
                        matches!(
                            flt.as_str(),
                            "fail:" | "err:" | "error:" | "out_err:" | "cleanup_err:"
                        ) || (is_out_param_transfer && flt == "cleanup:")
                    });
                if is_success_return_before_fail_label {
                    continue;
                }
                let returns_early = r_low.starts_with("return ")
                    || r_low == "return;"
                    || r_low == "return"
                    || r_low.starts_with("throw ")
                    || r_low.starts_with("raise ")
                    || (r_low.contains(") return ") && !is_handle_null_err_guard(rt, var));
                let prev_non_empty = rest_lines[..r_off]
                    .iter()
                    .rev()
                    .find(|l| !l.trim().is_empty())
                    .map(|l| l.to_ascii_lowercase())
                    .unwrap_or_default();
                let has_close_in_str = |s: &str| {
                    s.contains(&format!("close({})", var_low))
                        || s.contains(&format!("fclose({})", var_low))
                        || s.contains(&format!("free({})", var_low))
                        || s.contains(&format!("{}.close(", var_low))
                };
                let closed_right_before =
                    has_close_in_str(&r_low) || has_close_in_str(&prev_non_empty);
                if returns_early && !closed_right_before {
                    out.push(make_phase9_finding(
                        "SMG-ENG-LEAK",
                        "HIGH",
                        format!(
                            "Resource/handle `{}` (line {}) leaked on early return/error path inside `{}`",
                            var, acq_line, f.fn_name
                        ),
                        rel_path,
                        acq_line + 1 + r_off,
                        &f.fn_name,
                        SinkKind::ResourceLeak,
                        GuardKind::ResourceCleanup,
                        Confidence::Confirmed,
                        "Ensure handle cleanup runs on all exit paths using RAII (`std::unique_ptr`), `defer handle.Close()`, `try/finally`, or `goto cleanup;`.",
                    ));
                    break;
                }
            }
        } else {
            // Skip C++ class member fields (`m_fd`, `fd_`), out-parameter dereferences (`*r_ = accept(...)`),
            // and C++ constructor member initializations closed by RAII destructors (GAP-212).
            let is_cpp_member_field = matches!(lang, Language::Cpp)
                && (var.starts_with("m_")
                    || (var.len() > 2 && var.ends_with('_'))
                    || trimmed.starts_with('*')
                    || lines.first().is_some_and(|hdr| {
                        hdr.contains("::")
                            && hdr
                                .split('(')
                                .next()
                                .and_then(|s| s.rsplit_once("::"))
                                .is_some_and(|(lhs, rhs)| {
                                    lhs.rsplit(|c: char| !c.is_alphanumeric() && c != '_')
                                        .next()
                                        == Some(rhs.trim())
                                })
                    }));
            if is_cpp_member_field {
                continue;
            }
            // Never closed anywhere in non-factory function (heuristic: handle may transfer via struct/out-param)
            out.push(make_phase9_finding(
                "SMG-ENG-LEAK",
                "MEDIUM",
                format!(
                    "Resource/handle `{}` acquired in `{}` is never closed or released",
                    var, f.fn_name
                ),
                rel_path,
                acq_line,
                &f.fn_name,
                SinkKind::ResourceLeak,
                GuardKind::ResourceCleanup,
                Confidence::Heuristic,
                "Release every acquired file/socket/DB handle with RAII, `defer`, `try-with-resources`/`using`, or `close()`/`free()`.",
            ));
        }
    }
}
