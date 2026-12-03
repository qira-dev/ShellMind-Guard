# ShellMind Guard Canonical Rule Catalog (`177` Rules)

Generated directly from `smg rules --json` (`v2.1.7`). SARIF `helpUri` links resolve to the lowercase rule anchors below.

## ai (11 rules)

### <a id="smg-ai-001"></a>`SMG-AI-001` — Unsanitized LLM output or unbounded agent tool loop executes dangerous sinks
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Validate LLM outputs with strict Zod/JSON schemas, restrict tool dispatch to explicit allowlists, cap `maxSteps`, and require user approval for state mutations.

### <a id="smg-ai-chat-template-ssti"></a>`SMG-AI-CHAT-TEMPLATE-SSTI` — Malicious Jinja2 SSTI payload inside model `tokenizer_config.json` `chat_template`
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Render chat templates exclusively inside a restricted Jinja2 `ImmutableSandboxedEnvironment` and reject templates touching dunder attributes.

### <a id="smg-ai-indirect-prompt-inj"></a>`SMG-AI-INDIRECT-PROMPT-INJ` — Indirect Prompt Injection via untrusted external content concatenated into LLM prompt
- **Severity:** `HIGH` | **Layer:** `ai`
- **Remediation:** Keep system instructions static, isolate untrusted RAG/external text in delimited user messages, and enforce structured output schemas.

### <a id="smg-ai-llm-to-tool-rce"></a>`SMG-AI-LLM-TO-TOOL-RCE` — LLM completion output executed directly in OS shell, `eval`, or SQL sink
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Never pass raw LLM output to `eval`/`shell=True`/SQL; validate tool calls against an explicit typed allowlist and sandbox side effects.

### <a id="smg-ai-pickle-malicious-opcode"></a>`SMG-AI-PICKLE-MALICIOUS-OPCODE` — Malicious Pickle `GLOBAL`/`STACK_GLOBAL`/`REDUCE` opcode inside ML checkpoint binary
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Quarantine the artifact, never deserialize it with `pickle`/`torch.load`, and re-export weights in `safetensors` format.

### <a id="smg-ai-pickle-rce"></a>`SMG-AI-PICKLE-RCE` — Unsafe ML model pickle/joblib/numpy deserialization RCE
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Use `safetensors`, ONNX, or `numpy.load(..., allow_pickle=False)` for untrusted ML weights and datasets.

### <a id="smg-ai-remote-code"></a>`SMG-AI-REMOTE-CODE` — HuggingFace remote code execution enabled (`trust_remote_code=True`)
- **Severity:** `HIGH` | **Layer:** `ai`
- **Remediation:** Disable `trust_remote_code` or pin audited model repositories to immutable commit SHAs in an isolated build environment.

### <a id="smg-ai-torch-pickle"></a>`SMG-AI-TORCH-PICKLE` — Unsafe PyTorch checkpoint load (`torch.load` without `weights_only=True`)
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Pass `weights_only=True` to `torch.load` or distribute model tensors in `safetensors` format.

### <a id="smg-mcp-tool-poisoning"></a>`SMG-MCP-TOOL-POISONING` — MCP Tool Poisoning / Rug-Pull instruction embedded in tool description
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Audit and hash-pin third-party MCP tool schemas, strip hidden directives, and enforce least-privilege filesystem/network boundaries.

### <a id="smg-mcp-unicode-stego"></a>`SMG-MCP-UNICODE-STEGO` — Hidden Unicode Tags or Bidi override characters in MCP tool definition
- **Severity:** `HIGH` | **Layer:** `ai`
- **Remediation:** Strip and reject Unicode Tag blocks, Bidi control characters, and zero-width runs from MCP manifests and tool descriptions.

### <a id="smg-mcp-unsafe-stdio"></a>`SMG-MCP-UNSAFE-STDIO` — MCP server spawns shell command via untrusted stdio transport (`sh -c` / `cmd /c`)
- **Severity:** `HIGH` | **Layer:** `ai`
- **Remediation:** Invoke pinned absolute binary paths directly without shell wrappers and restrict filesystem/network permissions.

## api (9 rules)

### <a id="smg-api-001"></a>`SMG-API-001` — GraphQL depth/introspection exposure or unauthenticated WebSocket/gRPC sink
- **Severity:** `HIGH` | **Layer:** `api`
- **Remediation:** Add query depth/cost limits, disable production introspection, and authenticate WebSocket handshakes and gRPC metadata interceptors.

### <a id="smg-gql-debug-field"></a>`SMG-GQL-DEBUG-FIELD` — GraphQL schema exposes debug, internal, or administrative field in production
- **Severity:** `MEDIUM` | **Layer:** `api`
- **Remediation:** Remove debug fields from production schemas and gate admin resolvers behind strict RBAC.

### <a id="smg-gql-introspection"></a>`SMG-GQL-INTROSPECTION` — Live GraphQL endpoint permits unauthenticated schema introspection (`__schema`)
- **Severity:** `MEDIUM` | **Layer:** `api`
- **Remediation:** Disable GraphQL introspection in production environments and enforce query depth/complexity limits.

### <a id="smg-gql-no-query-root"></a>`SMG-GQL-NO-QUERY-ROOT` — GraphQL schema audit could not locate a standard `Query` root type
- **Severity:** `LOW` | **Layer:** `api`
- **Remediation:** Verify GraphQL root type bindings and restrict schema exposure in production.

### <a id="smg-gql-sensitive-field"></a>`SMG-GQL-SENSITIVE-FIELD` — GraphQL schema exposes sensitive credential or secret field name
- **Severity:** `HIGH` | **Layer:** `api`
- **Remediation:** Remove internal secrets/hashes from GraphQL SDL types and enforce field-level authorization.

### <a id="smg-oapi-apikey-query"></a>`SMG-OAPI-APIKEY-QUERY` — OpenAPI specification transmits API key in URL query string
- **Severity:** `HIGH` | **Layer:** `api`
- **Remediation:** Move API keys from URL query parameters into HTTP `Authorization` or custom request headers.

### <a id="smg-oapi-basic-auth"></a>`SMG-OAPI-BASIC-AUTH` — OpenAPI specification uses HTTP Basic authentication scheme
- **Severity:** `MEDIUM` | **Layer:** `api`
- **Remediation:** Replace HTTP Basic auth with short-lived OAuth2/OIDC bearer tokens or mTLS.

### <a id="smg-oapi-insecure-server"></a>`SMG-OAPI-INSECURE-SERVER` — OpenAPI specification declares cleartext `http://` production server endpoint
- **Severity:** `HIGH` | **Layer:** `api`
- **Remediation:** Use `https://` for all non-local OpenAPI server URLs and enforce HSTS.

### <a id="smg-oapi-no-auth-scheme"></a>`SMG-OAPI-NO-AUTH-SCHEME` — OpenAPI specification defines API endpoints without any `securitySchemes`
- **Severity:** `HIGH` | **Layer:** `api`
- **Remediation:** Declare explicit authentication schemes (`bearer`/OAuth2/OIDC) and apply them to protected operations.

## auth (1 rules)

### <a id="smg-auth-001"></a>`SMG-AUTH-001` — Missing authentication middleware on privileged state mutation
- **Severity:** `HIGH` | **Layer:** `auth`
- **Remediation:** Attach authentication middleware (`requireAuth`, `verifyJwt`, `UseGuards`, `protectedProcedure`, `@login_required`) before reaching state mutations.

## cicd (2 rules)

### <a id="smg-cicd-001"></a>`SMG-CICD-001` — GitHub Actions Pwn-Request expression injection (`pull_request_target` + `run:`)
- **Severity:** `CRITICAL` | **Layer:** `cicd`
- **Remediation:** Pass untrusted event context fields via `env:` variables quoted inside shell commands instead of inline `${{ ... }}` interpolation.

### <a id="smg-cicd-002"></a>`SMG-CICD-002` — CI/CD excessive token scope (`permissions: write-all`) or unpinned `@main` action
- **Severity:** `HIGH` | **Layer:** `cicd`
- **Remediation:** Scope workflow `permissions` to minimum read access and pin third-party actions to full 40-character commit SHAs.

## cmdi (3 rules)

### <a id="smg-cmdi-001"></a>`SMG-CMDI-001` — OS Command Injection via shell interpolation
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Use argument-array process APIs (`execFile`, `Command::new`, `shell=False`) and strictly validate arguments.

### <a id="smg-cmdi-deser"></a>`SMG-CMDI-DESER` — Insecure Deserialization (`pickle.loads` / `yaml.load` / `ObjectInputStream`)
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Switch to JSON or safe loaders (`yaml.safe_load`) and avoid deserializing untrusted binary object graphs.

### <a id="smg-cmdi-ssti"></a>`SMG-CMDI-SSTI` — Server-Side Template Injection (SSTI)
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Always render static template files on disk and pass user data strictly as template context variables.

## config (21 rules)

### <a id="smg-cfg-cookie"></a>`SMG-CFG-COOKIE` — Insecure session/auth cookie attribute (`HttpOnly`, `Secure`, `SameSite`)
- **Severity:** `MEDIUM` | **Layer:** `config`
- **Remediation:** Set `HttpOnly: true`, `Secure: true`, and `SameSite: 'lax'` or `'strict'` on session and CSRF cookies.

### <a id="smg-cfg-cors"></a>`SMG-CFG-CORS` — Wildcard CORS origin (`*`) paired with credentials or privileged frameworks
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Enforce an explicit origin allowlist and never pair wildcard `*` origins with credentials.

### <a id="smg-cfg-crypto"></a>`SMG-CFG-CRYPTO` — Weak legacy cryptographic primitive in security configuration
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Upgrade to `Argon2id`, `AES-256-GCM`, and `SHA-256`/`SHA-384`.

### <a id="smg-cfg-debug"></a>`SMG-CFG-DEBUG` — Production debug mode enabled (`DEBUG = True` / stack trace exposure)
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Disable debug flags in deployed environments and configure structured server-side error logging.

### <a id="smg-cfg-docker"></a>`SMG-CFG-DOCKER` — Insecure Dockerfile or Docker Compose host privilege configuration
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Run containers as an unprivileged UID, remove `docker.sock`/`host` namespace mounts, and avoid remote `ADD` URLs.

### <a id="smg-cfg-http-host"></a>`SMG-CFG-HTTP-HOST` — Wildcard HTTP Host validation (`ALLOWED_HOSTS = ['*']`)
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Enumerate exact trusted hostnames in `ALLOWED_HOSTS`.

### <a id="smg-cfg-iac-crypto"></a>`SMG-CFG-IAC-CRYPTO` — Disabled encryption at rest, HTTP forwarding, or weak TLS in IaC
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Enable `storage_encrypted = true` / `encrypted = true`, enforce TLS 1.2+/1.3, and enable KMS key rotation.

### <a id="smg-cfg-iac-iam"></a>`SMG-CFG-IAC-IAM` — Over-permissive IAM `*` action/resource policy or GKE legacy ABAC
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Follow least-privilege IAM actions/resources and disable legacy GKE ABAC.

### <a id="smg-cfg-iac-ipc"></a>`SMG-CFG-IAC-IPC` — Cloud IaC container/task host namespace or IPC isolation disabled
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Isolate container PID/IPC/network namespaces and avoid sharing host namespaces in cloud task definitions.

### <a id="smg-cfg-iac-log"></a>`SMG-CFG-IAC-LOG` — Cloud IaC audit logging, versioning, or backup monitoring disabled
- **Severity:** `MEDIUM` | **Layer:** `config`
- **Remediation:** Enable cloud audit logging, immutable log validation, and backup retention policies across IaC resources.

### <a id="smg-cfg-iac-net"></a>`SMG-CFG-IAC-NET` — Public `0.0.0.0/0` network ingress or IMDSv1 exposure in Terraform/HCL
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Restrict ingress CIDRs to trusted internal/bastion ranges and enforce IMDSv2 (`http_tokens = "required"`).

### <a id="smg-cfg-iac-public"></a>`SMG-CFG-IAC-PUBLIC` — Public cloud storage, database, or resource policy exposure
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Set buckets and databases private, enable full S3 public access blocks, and scope resource policy principals/conditions.

### <a id="smg-cfg-jwt-logic"></a>`SMG-CFG-JWT-LOGIC` — Unverified JWT signature (`jwt.decode` / `alg: none` / `verify_signature: False`)
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Always verify JWT signatures with an explicit strong algorithm allowlist before trusting claims.

### <a id="smg-cfg-proto"></a>`SMG-CFG-PROTO` — Prototype pollution, PHP `extract($_REQUEST)`, or Electron preload isolation bypass
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Reject `__proto__`/`constructor`/`prototype` keys (`Object.hasOwn`), use `Map`/`Object.create(null)`, and keep `contextIsolation: true`.

### <a id="smg-cfg-smuggle"></a>`SMG-CFG-SMUGGLE` — Reverse proxy preserves untrusted forwarding headers
- **Severity:** `MEDIUM` | **Layer:** `config`
- **Remediation:** Use `ProxyRequest.Rewrite` and explicitly strip untrusted `X-Forwarded-*` headers.

### <a id="smg-cfg-sql-exec"></a>`SMG-CFG-SQL-EXEC` — SQL `SECURITY DEFINER` procedure builds dynamic SQL with `EXECUTE format`
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Use `%I` for identifiers and `USING` parameter binding for all values inside `EXECUTE format(...)`.

### <a id="smg-cfg-sql-priv"></a>`SMG-CFG-SQL-PRIV` — Dangerous database privilege escalation (`SUPERUSER` / `writable_schema`)
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Run applications with least-privilege DB roles and forbid `SUPERUSER`/`writable_schema` in migrations.

### <a id="smg-cfg-sql-rls"></a>`SMG-CFG-SQL-RLS` — Multi-tenant database table disables Row-Level Security (RLS)
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Keep Row-Level Security enabled with strict `FORCE ROW LEVEL SECURITY` policies.

### <a id="smg-cfg-sql-searchpath"></a>`SMG-CFG-SQL-SEARCHPATH` — SQL `SECURITY DEFINER` function omits immutable `SET search_path`
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Pin `SET search_path = pg_catalog, pg_temp` on every `SECURITY DEFINER` routine.

### <a id="smg-cfg-tls"></a>`SMG-CFG-TLS` — TLS certificate/hostname verification disabled or legacy TLSv1.0/1.1 enabled
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Enable strict TLS 1.2+/1.3 certificate chain and hostname verification in all clients.

### <a id="smg-cfg-xxe"></a>`SMG-CFG-XXE` — XML External Entity (XXE) processing enabled on XML parser
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Disallow `DOCTYPE` declarations (`disallow-doctype-decl`), set `XmlResolver = null` + `DtdProcessing.Prohibit`, or use `defusedxml`.

## crypto (1 rules)

### <a id="smg-crypto-001"></a>`SMG-CRYPTO-001` — Weak cipher mode (`AES-ECB` / static IV) or timing-vulnerable HMAC comparison
- **Severity:** `HIGH` | **Layer:** `crypto`
- **Remediation:** Use `AES-256-GCM` / `ChaCha20-Poly1305` with fresh random nonces and constant-time equality (`timingSafeEqual` / `compare_digest`).

## csrf (1 rules)

### <a id="smg-csrf-001"></a>`SMG-CSRF-001` — State-changing cookie/session endpoint missing CSRF protection
- **Severity:** `HIGH` | **Layer:** `csrf`
- **Remediation:** Require anti-CSRF tokens (`csurf`/`csrfProtect`), set `SameSite=Lax`/`Strict` on session cookies, or use `Authorization: Bearer` tokens.

## dast (19 rules)

### <a id="smg-dast-cache"></a>`SMG-DAST-CACHE` — DAST probe detected cacheable authenticated or sensitive HTTP response
- **Severity:** `LOW` | **Layer:** `dast`
- **Remediation:** Emit `Cache-Control: no-store` on authenticated and sensitive API/HTML responses.

### <a id="smg-dast-clickjack"></a>`SMG-DAST-CLICKJACK` — DAST probe detected missing clickjacking protection (`X-Frame-Options` / `frame-ancestors`)
- **Severity:** `LOW` | **Layer:** `dast`
- **Remediation:** Set CSP `frame-ancestors 'none'` (or trusted origins) and `X-Frame-Options: DENY`.

### <a id="smg-dast-cmdi"></a>`SMG-DAST-CMDI` — DAST probe confirmed OS command injection execution
- **Severity:** `CRITICAL` | **Layer:** `dast`
- **Remediation:** Eliminate shell invocation (`shell=False`/`execFile`/`Command::new`) and allowlist input characters.

### <a id="smg-dast-cookie"></a>`SMG-DAST-COOKIE` — DAST probe detected session cookie missing `HttpOnly`, `Secure`, or `SameSite` flags
- **Severity:** `MEDIUM` | **Layer:** `dast`
- **Remediation:** Set `HttpOnly`, `Secure`, and `SameSite=Lax` or `Strict` on all authentication cookies.

### <a id="smg-dast-cors"></a>`SMG-DAST-CORS` — DAST probe confirmed permissive CORS reflection with credentials
- **Severity:** `HIGH` | **Layer:** `dast`
- **Remediation:** Never blindly reflect `Origin` or combine `*` with `Access-Control-Allow-Credentials: true`.

### <a id="smg-dast-csp"></a>`SMG-DAST-CSP` — DAST probe detected missing or unsafe `Content-Security-Policy` header
- **Severity:** `MEDIUM` | **Layer:** `dast`
- **Remediation:** Deploy a strict nonce- or hash-based `Content-Security-Policy` disabling inline script execution.

### <a id="smg-dast-domxss-src-sink"></a>`SMG-DAST-DOMXSS-SRC-SINK` — DAST probe detected client-side DOM XSS source-to-sink pattern
- **Severity:** `HIGH` | **Layer:** `dast`
- **Remediation:** Use safe text APIs (`textContent`) or sanitize HTML with DOMPurify before DOM insertion.

### <a id="smg-dast-graphql-introspection"></a>`SMG-DAST-GRAPHQL-INTROSPECTION` — DAST probe confirmed GraphQL introspection enabled on live endpoint
- **Severity:** `MEDIUM` | **Layer:** `dast`
- **Remediation:** Turn off GraphQL introspection in production builds and require authentication.

### <a id="smg-dast-hsts"></a>`SMG-DAST-HSTS` — DAST probe detected missing `Strict-Transport-Security` header
- **Severity:** `MEDIUM` | **Layer:** `dast`
- **Remediation:** Enable `Strict-Transport-Security` with at least a 1-year `max-age` on HTTPS origins.

### <a id="smg-dast-lfi"></a>`SMG-DAST-LFI` — DAST probe confirmed Local File Inclusion / Path Traversal file read
- **Severity:** `CRITICAL` | **Layer:** `dast`
- **Remediation:** Restrict file lookups to an explicit allowlist or canonicalize and assert containment under a base directory.

### <a id="smg-dast-nosniff"></a>`SMG-DAST-NOSNIFF` — DAST probe detected missing `X-Content-Type-Options: nosniff` header
- **Severity:** `LOW` | **Layer:** `dast`
- **Remediation:** Send `X-Content-Type-Options: nosniff` on all HTTP responses.

### <a id="smg-dast-perms"></a>`SMG-DAST-PERMS` — DAST probe detected missing `Permissions-Policy` header
- **Severity:** `LOW` | **Layer:** `dast`
- **Remediation:** Send an explicit least-privilege `Permissions-Policy` header.

### <a id="smg-dast-powered"></a>`SMG-DAST-POWERED` — DAST probe detected technology fingerprinting header (`X-Powered-By`)
- **Severity:** `INFO` | **Layer:** `dast`
- **Remediation:** Disable `X-Powered-By` headers in framework/proxy configuration.

### <a id="smg-dast-redirect"></a>`SMG-DAST-REDIRECT` — DAST probe confirmed unvalidated Open Redirect
- **Severity:** `HIGH` | **Layer:** `dast`
- **Remediation:** Validate redirect URLs strictly before issuing HTTP `3xx` responses.

### <a id="smg-dast-referrer"></a>`SMG-DAST-REFERRER` — DAST probe detected missing `Referrer-Policy` header
- **Severity:** `LOW` | **Layer:** `dast`
- **Remediation:** Configure `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.

### <a id="smg-dast-server-leak"></a>`SMG-DAST-SERVER-LEAK` — DAST probe detected verbose `Server` version banner
- **Severity:** `INFO` | **Layer:** `dast`
- **Remediation:** Suppress version details in reverse proxy and application server headers.

### <a id="smg-dast-sqli"></a>`SMG-DAST-SQLI` — DAST probe confirmed SQL injection error or boolean/time differential
- **Severity:** `CRITICAL` | **Layer:** `dast`
- **Remediation:** Use parameterized prepared statements for all database queries and suppress raw SQL error leakage.

### <a id="smg-dast-ssti"></a>`SMG-DAST-SSTI` — DAST probe confirmed Server-Side Template Injection (SSTI) expression evaluation
- **Severity:** `CRITICAL` | **Layer:** `dast`
- **Remediation:** Render static templates only and never compile untrusted strings as template expressions.

### <a id="smg-dast-xss"></a>`SMG-DAST-XSS` — DAST probe confirmed unescaped reflected Cross-Site Scripting (XSS)
- **Severity:** `HIGH` | **Layer:** `dast`
- **Remediation:** HTML-escape output by rendering context, set `Content-Type` explicitly, and enforce a nonce-based CSP.

## deep (6 rules)

### <a id="smg-boot-001"></a>`SMG-BOOT-001` — Sandbox target process failed health check or exited during boot
- **Severity:** `INFO` | **Layer:** `deep`
- **Remediation:** Ensure local dependencies and startup command succeed cleanly before running `--verify`.

### <a id="smg-fuzz-crash"></a>`SMG-FUZZ-CRASH` — Live sandbox verification triggered unhandled 5xx crash on fuzzed payload
- **Severity:** `CRITICAL` | **Layer:** `deep`
- **Remediation:** Validate all inputs defensively at boundaries and return structured 4xx client errors instead of panicking/500.

### <a id="smg-fuzz-encoding"></a>`SMG-FUZZ-ENCODING` — Live sandbox verification failed safely on NUL-byte or invalid UTF-8 payload
- **Severity:** `HIGH` | **Layer:** `deep`
- **Remediation:** Sanitize/reject NUL bytes and invalid UTF-8 sequences cleanly with 4xx errors.

### <a id="smg-fuzz-schema"></a>`SMG-FUZZ-SCHEMA` — Unvalidated financial/numeric route schema before live verification
- **Severity:** `HIGH` | **Layer:** `deep`
- **Remediation:** Validate numeric bounds (`> 0`, finite) with Zod/Joi/Pydantic schemas before DB/balance writes.

### <a id="smg-fuzz-tamper"></a>`SMG-FUZZ-TAMPER` — Live sandbox verification confirmed negative/zero amount tampering succeeded
- **Severity:** `HIGH` | **Layer:** `deep`
- **Remediation:** Reject negative, zero, NaN, and non-finite payment/quantity values with HTTP 400/422.

### <a id="smg-sandbox-unbootable"></a>`SMG-SANDBOX-UNBOOTABLE` — Active sandbox replay could not boot target application entrypoint
- **Severity:** `INFO` | **Layer:** `deep`
- **Remediation:** Configure `[sandbox]` build/start command and health endpoint if active `--verify` replay is desired.

## deps (3 rules)

### <a id="smg-dep-001"></a>`SMG-DEP-001` — Vulnerable, unpinned, or insecure-registry dependency
- **Severity:** `HIGH` | **Layer:** `deps`
- **Remediation:** Upgrade to the fixed version reported in advisory details and sync advisories via `smg deps sync`.

### <a id="smg-dep-proven"></a>`SMG-DEP-PROVEN` — Reachable vulnerable dependency symbol proven via call-graph import analysis
- **Severity:** `CRITICAL` | **Layer:** `deps`
- **Remediation:** Upgrade the affected dependency immediately to the fixed version and re-run lockfile verification.

### <a id="smg-dep-safeapi"></a>`SMG-DEP-SAFEAPI` — Vulnerable dependency present in lockfile with no reachable vulnerable API call
- **Severity:** `LOW` | **Layer:** `deps`
- **Remediation:** Upgrade the dependency when feasible and verify indirect/runtime invocation paths.

## dos (1 rules)

### <a id="smg-dos-001"></a>`SMG-DOS-001` — Catastrophic backtracking ReDoS via nested quantifiers
- **Severity:** `HIGH` | **Layer:** `dos`
- **Remediation:** Flatten nested quantifiers into linear non-ambiguous character classes and bound input string length before regex evaluation.

## engine (3 rules)

### <a id="smg-conc-deadlock"></a>`SMG-CONC-DEADLOCK` — Rust synchronous `Mutex`/`RwLock` guard held across `.await` point
- **Severity:** `CRITICAL` | **Layer:** `engine`
- **Remediation:** Drop synchronous lock guards in an inner scope before `.await` or switch to `tokio::sync::Mutex` when locking across awaits.

### <a id="smg-eng-deadlock"></a>`SMG-ENG-DEADLOCK` — Concurrency deadlock (`A->B`/`B->A` lock inversion, lock across `.await`, or `mem::forget(guard)`)
- **Severity:** `CRITICAL` | **Layer:** `engine`
- **Remediation:** Acquire multiple locks in canonical order (`std::scoped_lock`) and drop sync guards before `.await`.

### <a id="smg-eng-leak"></a>`SMG-ENG-LEAK` — File, socket, or DB handle leaked on early return or unclosed path
- **Severity:** `HIGH` | **Layer:** `engine`
- **Remediation:** Close handles on every exit branch using RAII, `defer`, `using`/`with`, or `try { ... } finally`.

## frontend (5 rules)

### <a id="smg-fe-404"></a>`SMG-FE-404` — Frontend <-> Backend contract mismatch (missing/broken API endpoint path)
- **Severity:** `MEDIUM` | **Layer:** `frontend`
- **Remediation:** Align frontend request paths with mounted backend routes.

### <a id="smg-fe-err"></a>`SMG-FE-ERR` — Frontend API/async call swallows rejection or omits error handling
- **Severity:** `MEDIUM` | **Layer:** `frontend`
- **Remediation:** Propagate errors cleanly to UI state and avoid empty `.catch(() => {})` handlers.

### <a id="smg-fe-msg"></a>`SMG-FE-MSG` — Insecure `window.postMessage` origin check or `document.domain` relaxation
- **Severity:** `HIGH` | **Layer:** `frontend`
- **Remediation:** Enforce exact `event.origin` allowlists in `message` handlers and pass explicit origins to `postMessage()`.

### <a id="smg-fe-storage"></a>`SMG-FE-STORAGE` — Authentication token or secret stored in browser `localStorage`/`sessionStorage`
- **Severity:** `MEDIUM` | **Layer:** `frontend`
- **Remediation:** Store session credentials in `HttpOnly; Secure; SameSite=Lax` cookies instead of Web Storage.

### <a id="smg-fe-tabnab"></a>`SMG-FE-TABNAB` — External link with `target="_blank"` missing `rel="noopener noreferrer"`
- **Severity:** `LOW` | **Layer:** `frontend`
- **Remediation:** Add `rel="noopener noreferrer"` to external links opened with `target="_blank"`.

## hw (11 rules)

### <a id="smg-hw-boot"></a>`SMG-HW-BOOT` — SecureBoot / OTA flash write missing signature verification or anti-rollback gate
- **Severity:** `CRITICAL` | **Layer:** `hw`
- **Remediation:** Enforce dominating cryptographic signature verification AND monotonic version fuse checks prior to flashing/booting.

### <a id="smg-hw-bounds"></a>`SMG-HW-BOUNDS` — Firmware signed-to-`size_t` integer wraparound or unchecked offset + len buffer copy
- **Severity:** `CRITICAL` | **Layer:** `hw`
- **Remediation:** Verify non-negative signed bounds and overflow-safe relational `off <= cap && len <= cap - off` checks before copying.

### <a id="smg-hw-ct"></a>`SMG-HW-CT` — Secret-dependent branch or S-box lookup leaks constant-time timing side channel
- **Severity:** `MEDIUM` | **Layer:** `hw`
- **Remediation:** Eliminate secret branches and dynamic S-box indexing with bitwise constant-time selects.

### <a id="smg-hw-dma"></a>`SMG-HW-DMA` — Embedded DMA transfer missing D-Cache clean (TX) or invalidate (RX) coherency barrier
- **Severity:** `HIGH` | **Layer:** `hw`
- **Remediation:** Clean D-Cache before DMA TX, invalidate D-Cache after DMA RX, or place DMA buffers in non-cacheable MPU/DTCM memory.

### <a id="smg-hw-irq"></a>`SMG-HW-IRQ` — RTOS interrupt self-deadlock or cross-function ABBA lock-order inversion
- **Severity:** `CRITICAL` | **Layer:** `hw`
- **Remediation:** Use `spin_lock_irqsave` / `critical_section::with` for ISR-shared locks and enforce one strict lock hierarchy.

### <a id="smg-hw-linker"></a>`SMG-HW-LINKER` — Firmware linker script declares `rwx` (writable + executable) memory region violating W^X
- **Severity:** `HIGH` | **Layer:** `hw`
- **Remediation:** Enforce W^X separation in linker scripts and MPU configuration: mark SRAM `rw` (non-executable) and Flash `rx` (read-only).

### <a id="smg-hw-mmio"></a>`SMG-HW-MMIO` — MMIO physical address write targets Flash or unmapped/unbounded register offset
- **Severity:** `HIGH` | **Layer:** `hw`
- **Remediation:** Validate MMIO bases against board SVD/linker memory maps and mask dynamic offsets inside peripheral bounds.

### <a id="smg-hw-secrets"></a>`SMG-HW-SECRETS` — Hardcoded JTAG/SWD debug backdoor or firmware provisioning key
- **Severity:** `CRITICAL` | **Layer:** `hw`
- **Remediation:** Store device-unique root secrets in hardware OTP/eFuse keystores and disable debug backdoors in release builds.

### <a id="smg-hw-stack"></a>`SMG-HW-STACK` — Firmware linker memory region overlap, unbounded recursion, or WCSD stack overflow
- **Severity:** `CRITICAL` | **Layer:** `hw`
- **Remediation:** Keep all linker MEMORY regions strictly disjoint, eliminate unbounded recursion, and bound worst-case task + ISR stack frames within SRAM.

### <a id="smg-hw-toctou"></a>`SMG-HW-TOCTOU` — DMA or `__user` double-fetch Time-of-Check-to-Time-of-Use race
- **Severity:** `HIGH` | **Layer:** `hw`
- **Remediation:** Snapshot untrusted DMA/__user structs into local register/stack copies via `copy_from_user` or `READ_ONCE` before validation.

### <a id="smg-hw-typestate"></a>`SMG-HW-TYPESTATE` — Firmware Use-After-Free, Double-Free, or unzeroized secret key buffer
- **Severity:** `HIGH` | **Layer:** `hw`
- **Remediation:** Zero pointers after free and scrub stack/heap cryptographic buffers with `explicit_bzero`, `memset_s`, or `ZeroizeOnDrop`.

## idor (1 rules)

### <a id="smg-idor-001"></a>`SMG-IDOR-001` — Authenticated DB lookup/mutation lacks actor ownership predicate
- **Severity:** `HIGH` | **Layer:** `idor`
- **Remediation:** Scope database reads and updates using the server-verified caller identity (`req.user.id` / `current_user.id`) rather than request parameters alone.

## k8s (2 rules)

### <a id="smg-k8s-001"></a>`SMG-K8S-001` — Kubernetes privileged container, `hostPID`, or sensitive `hostPath` breakout risk
- **Severity:** `CRITICAL` | **Layer:** `k8s`
- **Remediation:** Set `privileged: false`, `allowPrivilegeEscalation: false`, drop `ALL` capabilities, and avoid host socket/root mounts.

### <a id="smg-k8s-002"></a>`SMG-K8S-002` — Kubernetes RBAC `ClusterRole` / `Role` wildcard `*/*` grant
- **Severity:** `CRITICAL` | **Layer:** `k8s`
- **Remediation:** Restrict RBAC rules strictly to minimal resource types and non-destructive verbs.

## memory (2 rules)

### <a id="smg-eng-int"></a>`SMG-ENG-INT` — Integer overflow in buffer allocation size (`malloc(a * b)` / `wrapping_mul`)
- **Severity:** `CRITICAL` | **Layer:** `memory`
- **Remediation:** Use checked integer arithmetic (`__builtin_mul_overflow`, `calloc`, `checked_mul`, `Layout::array`) before allocation.

### <a id="smg-mem-bounds"></a>`SMG-MEM-BOUNDS` — Native memory bounds, format-string, or uninitialized Rust `unsafe` UB
- **Severity:** `CRITICAL` | **Layer:** `memory`
- **Remediation:** Use bounded copies, explicit capacity validation, literal format specifiers, and checked indexing.

## mobile (3 rules)

### <a id="smg-mob-ipc"></a>`SMG-MOB-IPC` — Mobile IPC exposure (exported components, mutable PendingIntent, or WebView bridge)
- **Severity:** `HIGH` | **Layer:** `mobile`
- **Remediation:** Set `android:exported="false"`, use `FLAG_IMMUTABLE`, disable WebView file access, and allowlist deep-link hosts.

### <a id="smg-mob-storage"></a>`SMG-MOB-STORAGE` — Mobile plaintext credential storage (`SharedPreferences` / `UserDefaults` / unencrypted Hive)
- **Severity:** `HIGH` | **Layer:** `mobile`
- **Remediation:** Use `EncryptedSharedPreferences`/Keychain/`FlutterSecureStorage` or encrypted Hive boxes with device-locked key protection.

### <a id="smg-mob-tls"></a>`SMG-MOB-TLS` — Mobile TLS trust bypass (`TrustManager`, `badCertificateCallback`, cleartext ATS)
- **Severity:** `CRITICAL` | **Layer:** `mobile`
- **Remediation:** Disable cleartext traffic in release builds, preserve default X509 validation, and pin server certificates.

## oauth (2 rules)

### <a id="smg-auth-pkce"></a>`SMG-AUTH-PKCE` — OAuth2 authorization flow missing PKCE, CSRF `state`, or `redirect_uri` allowlist
- **Severity:** `HIGH` | **Layer:** `oauth`
- **Remediation:** Require PKCE (`S256`), bind unpredictable per-session `state`, and match `redirect_uri` against an exact pre-registered allowlist.

### <a id="smg-oauth-001"></a>`SMG-OAUTH-001` — Live verification confirmed OAuth2 authorization bypass or missing state/PKCE
- **Severity:** `HIGH` | **Layer:** `oauth`
- **Remediation:** Enforce per-request OAuth `state`, S256 PKCE, and exact pre-registered `redirect_uri` matching.

## path (1 rules)

### <a id="smg-path-001"></a>`SMG-PATH-001` — Path Traversal to arbitrary filesystem read/write
- **Severity:** `HIGH` | **Layer:** `path`
- **Remediation:** Canonicalize (`realpath`/`path.resolve`) and enforce a base-directory prefix check or `path.basename`.

## pqc (20 rules)

### <a id="smg-elf-broken-crypto"></a>`SMG-ELF-BROKEN-CRYPTO` — Compiled ELF binary links deprecated MD5, SHA-1, DES, or RC4 crypto symbols
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Migrate linked libraries and code away from MD5/SHA-1/DES/RC4 to SHA-256/SHA-3 and AES-256-GCM.

### <a id="smg-elf-quantum-vuln"></a>`SMG-ELF-QUANTUM-VULN` — Compiled ELF binary links Shor-vulnerable RSA/ECDSA/DH without PQC hybrid symbols
- **Severity:** `MEDIUM` | **Layer:** `pqc`
- **Remediation:** Plan binary library upgrades to OpenSSL 3.5+ or liboqs supporting hybrid ML-KEM-768 and ML-DSA-65.

### <a id="smg-pqc-downgrade"></a>`SMG-PQC-DOWNGRADE` — Silent fallback from post-quantum hybrid negotiation to classical RSA/ECDH
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Fail closed when required hybrid PQC handshakes are downgraded to classical-only suites.

### <a id="smg-pqc-grover"></a>`SMG-PQC-GROVER` — Grover/BHT quantum bit-strength reduction below 128-bit PQC floor
- **Severity:** `MEDIUM` | **Layer:** `pqc`
- **Remediation:** Upgrade symmetric encryption to `AES-256` / `ChaCha20-Poly1305` and hashes to `SHA-384`+.

### <a id="smg-pqc-hndl"></a>`SMG-PQC-HNDL` — Mosca Harvest-Now-Decrypt-Later (HNDL) urgent quantum confidentiality exposure
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Upgrade long-lived key exchange to hybrid FIPS 203 `X25519MLKEM768` / `ML-KEM-768+` under `--compliance pqc`.

### <a id="smg-pqc-hybrid"></a>`SMG-PQC-HYBRID` — Hybrid KDF combiner omits classical or ML-KEM shared secret component
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Combine both `K_classic || K_pqc` plus ciphertext/public-key context inside a domain-separated KDF.

### <a id="smg-pqc-params"></a>`SMG-PQC-PARAMS` — Weak FIPS PQC parameter set (`ML-KEM-512`/`ML-DSA-44`) or non-CSPRNG seed
- **Severity:** `CRITICAL` | **Layer:** `pqc`
- **Remediation:** Select `ML-KEM-768+` / `ML-DSA-65+` and supply cryptographic OS CSPRNG randomness (`OsRng`/`getrandom`).

### <a id="smg-pqc-shor"></a>`SMG-PQC-SHOR` — Shor-vulnerable classical public-key algorithm (`B_PQ = 0` bits)
- **Severity:** `MEDIUM` | **Layer:** `pqc`
- **Remediation:** Inventory affected keys via `--cbom` and plan staged migration to FIPS 204 `ML-DSA-65+` / FIPS 205 `SLH-DSA`.

### <a id="smg-tls-cert-expired"></a>`SMG-TLS-CERT-EXPIRED` — Live TLS endpoint serves an expired X.509 leaf certificate
- **Severity:** `CRITICAL` | **Layer:** `pqc`
- **Remediation:** Renew and deploy a valid X.509 certificate immediately and automate rotation.

### <a id="smg-tls-cert-hostname"></a>`SMG-TLS-CERT-HOSTNAME` — Live TLS certificate hostname mismatch (SAN/CN does not match target host)
- **Severity:** `CRITICAL` | **Layer:** `pqc`
- **Remediation:** Reissue the TLS certificate with the exact target hostname in the X.509 Subject Alternative Name (SAN) extension.

### <a id="smg-tls-cert-invalid"></a>`SMG-TLS-CERT-INVALID` — Live TLS endpoint serves a malformed or invalid X.509 certificate
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Regenerate and deploy a valid X.509v3 certificate and complete intermediate chain.

### <a id="smg-tls-cert-not-yet-valid"></a>`SMG-TLS-CERT-NOT-YET-VALID` — Live TLS endpoint serves an X.509 leaf certificate not yet valid (`notBefore` in the future)
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Synchronize host clocks via NTP and deploy a certificate valid for the current time window.

### <a id="smg-tls-cert-untrusted"></a>`SMG-TLS-CERT-UNTRUSTED` — Live TLS endpoint serves a self-signed or untrusted-CA certificate
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Install a valid certificate chain signed by a trusted CA and include all required intermediate certificates.

### <a id="smg-tls-hsts"></a>`SMG-TLS-HSTS` — HTTPS endpoint omits `Strict-Transport-Security` (HSTS) header
- **Severity:** `MEDIUM` | **Layer:** `pqc`
- **Remediation:** Emit `Strict-Transport-Security: max-age=31536000; includeSubDomains` on all HTTPS responses.

### <a id="smg-tls-legacy"></a>`SMG-TLS-LEGACY` — Upgraded STARTTLS or TLS session negotiated legacy protocol version (< TLS 1.2)
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Restrict STARTTLS and TLS listeners strictly to TLS 1.2 and TLS 1.3.

### <a id="smg-tls-pqc-ready"></a>`SMG-TLS-PQC-READY` — TLS endpoint lacks hybrid post-quantum key exchange (`X25519MLKEM768`)
- **Severity:** `INFO` | **Layer:** `pqc`
- **Remediation:** Enable `X25519MLKEM768` in TLS 1.3 load balancers/reverse proxies (OpenSSL 3.5+, BoringSSL, Rustls).

### <a id="smg-tls-weak-cipher"></a>`SMG-TLS-WEAK-CIPHER` — TLS server accepts deprecated protocol version (SSLv3/TLS 1.0/1.1) or weak cipher suite
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Disable TLS 1.0/1.1 and non-AEAD ciphers; enforce TLS 1.3 with AEAD suites and hybrid ML-KEM key shares.

### <a id="smg-x509-expired"></a>`SMG-X509-EXPIRED` — X.509 DER certificate `notAfter` validity timestamp is expired
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Issue a fresh certificate and automate certificate rotation before expiration.

### <a id="smg-x509-no-san"></a>`SMG-X509-NO-SAN` — X.509 DER certificate omits Subject Alternative Name (SAN) extension
- **Severity:** `MEDIUM` | **Layer:** `pqc`
- **Remediation:** Re-issue the certificate with explicit DNS/IP Subject Alternative Name entries.

### <a id="smg-x509-weak-sig"></a>`SMG-X509-WEAK-SIG` — X.509 certificate signed with deprecated MD5 or SHA-1 hash algorithm
- **Severity:** `CRITICAL` | **Layer:** `pqc`
- **Remediation:** Replace MD5/SHA-1 certificates immediately with SHA-256/SHA-384 ECDSA or FIPS 204 ML-DSA certificates.

## queue (1 rules)

### <a id="smg-queue-001"></a>`SMG-QUEUE-001` — Async queue consumer drops auth/tenant/schema context before sink execution
- **Severity:** `HIGH` | **Layer:** `queue`
- **Remediation:** Propagate verified tenant/user identity from producer to worker and validate job payloads & idempotency keys before execution.

## race (1 rules)

### <a id="smg-race-001"></a>`SMG-RACE-001` — Missing ACID transaction / row lock / idempotency guard (Double-Spend Risk)
- **Severity:** `CRITICAL` | **Layer:** `race`
- **Remediation:** Wrap balance and payment mutations in a serializable/locking database transaction (`FOR UPDATE`) or atomic conditional update + idempotency key.

## secrets (16 rules)

### <a id="smg-sec-anthropic"></a>`SMG-SEC-ANTHROPIC` — Exposed Anthropic API secret key (`sk-ant-...`)
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke the Anthropic key in the Anthropic Console and load it exclusively from runtime secret storage.

### <a id="smg-sec-apikey"></a>`SMG-SEC-APIKEY` — Hardcoded third-party provider API key or webhook secret
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke/rotate the exposed key immediately and load credentials exclusively from secret managers or runtime env vars.

### <a id="smg-sec-aws"></a>`SMG-SEC-AWS` — Exposed AWS / Alibaba Cloud access key credential
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Rotate IAM keys via AWS STS/IAM immediately and adopt short-lived OIDC/IAM roles.

### <a id="smg-sec-client-env"></a>`SMG-SEC-CLIENT-ENV` — Server secret bundled via public client env prefix (`NEXT_PUBLIC_` / `VITE_`)
- **Severity:** `HIGH` | **Layer:** `secrets`
- **Remediation:** Rename private credentials without public bundler prefixes and access them strictly in server modules.

### <a id="smg-sec-custom"></a>`SMG-SEC-CUSTOM` — Organization custom `.gitleaks.toml` secret pattern (`SMG-SEC-CUSTOM-<ID>`)
- **Severity:** `HIGH` | **Layer:** `secrets`
- **Remediation:** Rotate the organization-specific token immediately and inject it via runtime secret storage.

### <a id="smg-sec-dburi"></a>`SMG-SEC-DBURI` — Database connection URI with embedded production password
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Inject DB credentials from runtime secrets or IAM DB authentication outside source control.

### <a id="smg-sec-entropy"></a>`SMG-SEC-ENTROPY` — Exposed credential, high-entropy secret, PEM key, or `.env` leak
- **Severity:** `HIGH` | **Layer:** `secrets`
- **Remediation:** Move secrets into runtime secret managers, ignore `.env*` in `.gitignore`, and rotate exposed credentials.

### <a id="smg-sec-env"></a>`SMG-SEC-ENV` — Sensitive `.env` or private key artifact not ignored by `.gitignore`
- **Severity:** `HIGH` | **Layer:** `secrets`
- **Remediation:** Remove sensitive env/key files from git history, rotate values, and add ignore rules to `.gitignore`.

### <a id="smg-sec-gcp"></a>`SMG-SEC-GCP` — Exposed Google Cloud / Gemini API key (`AIza...`)
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Rotate and restrict the API key in Google Cloud Console (API + IP/referrer scopes) and load from secret env vars.

### <a id="smg-sec-github"></a>`SMG-SEC-GITHUB` — Exposed GitHub Personal Access / Fine-Grained / App token
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke the exposed GitHub token in GitHub Settings and use short-lived `GITHUB_TOKEN` or secret injection.

### <a id="smg-sec-google"></a>`SMG-SEC-GOOGLE` — Exposed live-verified Google API credential (`AIza...`)
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke or restrict the Google API key in Google Cloud Console and move it to secret environment configuration.

### <a id="smg-sec-jwt"></a>`SMG-SEC-JWT` — Hardcoded signed JWT bearer token committed in code
- **Severity:** `HIGH` | **Layer:** `secrets`
- **Remediation:** Remove hardcoded JWT tokens and acquire tokens dynamically at runtime.

### <a id="smg-sec-key"></a>`SMG-SEC-KEY` — Private cryptographic PEM / SSH / PGP / Age key block committed
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke and re-issue affected keys/certificates and store private keys strictly outside version control.

### <a id="smg-sec-openai"></a>`SMG-SEC-OPENAI` — Exposed OpenAI API secret key (`sk-...` / `sk-proj-...`)
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke the exposed OpenAI key immediately and inject credentials via environment variables or a secret manager.

### <a id="smg-sec-slack"></a>`SMG-SEC-SLACK` — Exposed Slack bot, user, or app token (`xoxb-` / `xoxp-` / `xoxa-`)
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke the Slack token in Slack App Management and inject workspace tokens from encrypted secret storage.

### <a id="smg-sec-stripe"></a>`SMG-SEC-STRIPE` — Exposed live payment processor secret (`sk_live_` / `whsec_` / `rzp_live_`)
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Roll payment keys immediately in provider dashboard and load exclusively from encrypted secret env vars.

## smuggle (1 rules)

### <a id="smg-http-smuggle"></a>`SMG-HTTP-SMUGGLE` — HTTP CRLF response-header injection or untrusted Host header poisoning
- **Severity:** `HIGH` | **Layer:** `smuggle`
- **Remediation:** Strip CR/LF from headers, restrict redirects to allowlisted relative/origin URLs, and build sensitive links strictly from a fixed `APP_URL`.

## sqli (3 rules)

### <a id="smg-sqli-001"></a>`SMG-SQLI-001` — Dynamic SQL string construction reachable from untrusted input
- **Severity:** `CRITICAL` | **Layer:** `sqli`
- **Remediation:** Use parameterized prepared queries (`$1`, `?`) or safe ORM query builders.

### <a id="smg-sqli-mass"></a>`SMG-SQLI-MASS` — ORM Mass Assignment from raw request payload
- **Severity:** `HIGH` | **Layer:** `sqli`
- **Remediation:** Explicitly allowlist permitted fields or validate through a strict schema before persistence.

### <a id="smg-sqli-nosql"></a>`SMG-SQLI-NOSQL` — NoSQL operator injection or Redis Lua eval with untrusted payload
- **Severity:** `CRITICAL` | **Layer:** `sqli`
- **Remediation:** Validate inputs with Zod/Joi/Pydantic and coerce fields explicitly to primitives or `$eq`.

## ssrf (3 rules)

### <a id="smg-redirect-001"></a>`SMG-REDIRECT-001` — Live verification confirmed Open Redirect to external attacker origin
- **Severity:** `HIGH` | **Layer:** `ssrf`
- **Remediation:** Validate redirect targets against an exact allowlist or strict local-path regex rejecting `//` and `\`.

### <a id="smg-ssrf-001"></a>`SMG-SSRF-001` — Server-Side Request Forgery (SSRF) on server-side HTTP client
- **Severity:** `HIGH` | **Layer:** `ssrf`
- **Remediation:** Enforce HTTPS scheme, explicit hostname allowlist, and block loopback/link-local/RFC1918 targets.

### <a id="smg-ssrf-redirect"></a>`SMG-SSRF-REDIRECT` — Open Redirect via user-controlled destination URL
- **Severity:** `HIGH` | **Layer:** `ssrf`
- **Remediation:** Allow only verified relative paths (`/dashboard`) rejecting `//`, backslashes (`\`), and control characters, or use an explicit host allowlist.

## state (1 rules)

### <a id="smg-state-001"></a>`SMG-STATE-001` — Workflow state-machine bypass mutates fulfillment/payout status without prior-state check
- **Severity:** `HIGH` | **Layer:** `state`
- **Remediation:** Validate allowed finite-state transitions in application logic AND enforce atomic compare-and-set `WHERE status = 'EXPECTED_PREV'` predicates in SQL.

## web3 (21 rules)

### <a id="smg-move-ability-leak"></a>`SMG-MOVE-ABILITY-LEAK` — Move hot-potato / financial asset struct granted `copy` or `drop` ability
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Remove `copy` from scarce asset/capability structs and remove `drop` from flash-loan receipts so callers must settle them.

### <a id="smg-move-entry-no-auth"></a>`SMG-MOVE-ENTRY-NO-AUTH` — Privileged Move `public entry` function lacks capability or sender authorization
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Require a module-owned capability reference (`&AdminCap`) or explicit sender assertion on every privileged `public entry` function.

### <a id="smg-move-shared-cap"></a>`SMG-MOVE-SHARED-CAP` — Sui Move admin/treasury capability shared globally via `transfer::share_object`
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Transfer capability objects strictly to a controlled owner address or multisig via `transfer::transfer`, never `share_object`.

### <a id="smg-sol-arbitrary-cpi"></a>`SMG-SOL-ARBITRARY-CPI` — Solana Cross-Program Invocation (`invoke` / `invoke_signed`) targets unvalidated program ID
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Type CPI target accounts as Anchor `Program<'info, ExpectedProgram>` or assert `program.key() == &expected_program::ID` before `invoke`.

### <a id="smg-sol-init-if-needed"></a>`SMG-SOL-INIT-IF-NEEDED` — Solana Anchor `init_if_needed` re-initialization hazard without initialized-state check
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Prefer separate `init` and update instructions, or explicitly verify an `is_initialized` discriminator flag before mutating.

### <a id="smg-sol-pda-noncanonical"></a>`SMG-SOL-PDA-NONCANONICAL` — Solana `create_program_address` used with caller-supplied non-canonical PDA bump
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Derive canonical bumps with `Pubkey::find_program_address` or Anchor `#[account(seeds = [...], bump)]` and persist the canonical bump.

### <a id="smg-web3-access"></a>`SMG-WEB3-ACCESS` — Unprotected upgradeable initializer, privileged state mutator, arbitrary delegatecall, or tx.origin check
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Enforce `msg.sender` role modifiers / `initializer` guards on privileged entrypoints and forbid `tx.origin` or user-controlled `delegatecall` targets.

### <a id="smg-web3-diamond-clash"></a>`SMG-WEB3-DIAMOND-CLASH` — EIP-2535 Diamond facet 4-byte function selector collision
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Ensure all Diamond facet external/public functions have distinct 4-byte selectors and reject duplicate selectors in `diamondCut`.

### <a id="smg-web3-erc4626-inflation"></a>`SMG-WEB3-ERC4626-INFLATION` — ERC-4626 Vault vulnerable to first-depositor share inflation / donation attack
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Adopt OpenZeppelin ERC-4626 virtual offset (`_decimalsOffset()`) or mint dead shares to `address(0)` on initialization.

### <a id="smg-web3-flashloan-auth"></a>`SMG-WEB3-FLASHLOAN-AUTH` — Flash-loan callback (`executeOperation` / `uniswapV3FlashCallback`) lacks pool/initiator auth
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Verify both `msg.sender` equals the trusted pool contract AND `initiator == address(this)` inside every flash-loan callback.

### <a id="smg-web3-impl-selfdestruct"></a>`SMG-WEB3-IMPL-SELFDESTRUCT` — Upgradeable implementation contract exposes `selfdestruct` or `delegatecall` destruction risk
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Remove `selfdestruct` and arbitrary `delegatecall` entrypoints from upgradeable logic contracts.

### <a id="smg-web3-move"></a>`SMG-WEB3-MOVE` — Sui / Aptos Move missing capability authorization, public init exposure, or unchecked split
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Keep module `init` private (`fun init`), gate admin actions behind `&AdminCap`/`&OwnerCap`, and reject zero-value splits/flash receipts.

### <a id="smg-web3-oracle"></a>`SMG-WEB3-ORACLE` — Stale Chainlink oracle feed or flash-loan manipulable AMM spot reserve price
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Use TWAP / Chainlink feeds with strict positive price, `updatedAt` heartbeat, and `answeredInRound >= roundId` validation instead of single-block spot reserves.

### <a id="smg-web3-oracle-stale"></a>`SMG-WEB3-ORACLE-STALE` — Chainlink `latestRoundData()` omits staleness, round completeness, or positive price checks
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Validate positive answer, `updatedAt` staleness threshold, `answeredInRound >= roundId`, and L2 sequencer uptime feed where applicable.

### <a id="smg-web3-reentrancy"></a>`SMG-WEB3-REENTRANCY` — Checks-Effects-Interactions (CEI) or read-only reentrancy allows state drain
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Apply Checks-Effects-Interactions before external calls and guard both mutators and dependent view functions with ReentrancyGuard (`nonReentrant`).

### <a id="smg-web3-replay"></a>`SMG-WEB3-REPLAY` — Missing EIP-712 domain binding, nonce invalidation, or zero-signer ECDSA guard
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Use OpenZeppelin `ECDSA.recover`, bind EIP-712 `chainid` and `address(this)`, consume single-use nonces before external calls, and reject `address(0)`.

### <a id="smg-web3-rounding"></a>`SMG-WEB3-ROUNDING` — DeFi rational rounding precision loss, ERC-4626 first-depositor inflation, or fee-on-transfer mismatch
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Use virtual shares/offset or dead shares (`MINIMUM_LIQUIDITY`), multiply before dividing (`mulDiv`), and measure post-transfer balance deltas.

### <a id="smg-web3-solana"></a>`SMG-WEB3-SOLANA` — Solana Anchor / SVM missing Signer, owner check, canonical PDA bump, or CPI program validation
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Use typed Anchor `Signer<'info>`, `Account<'info, T>` with `has_one`/`constraint`, canonical `bump`, and `Program<'info, ...>` CPI wrappers.

### <a id="smg-web3-spot-oracle"></a>`SMG-WEB3-SPOT-ORACLE` — DeFi price calculation relies on flash-loan manipulable AMM spot reserves
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Replace instantaneous AMM spot reserve ratios with time-weighted average prices (TWAP) or validated Chainlink feeds.

### <a id="smg-web3-storage"></a>`SMG-WEB3-STORAGE` — EVM proxy / implementation storage layout slot collision
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Use canonical ERC-1967 storage slots for proxies and align upgradeable inheritance / ERC-7201 storage structs.

### <a id="smg-web3-uups-uninit"></a>`SMG-WEB3-UUPS-UNINIT` — UUPS / upgradeable implementation contract omits `_disableInitializers()` in constructor
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Call `_disableInitializers()` inside the logic contract constructor so the implementation itself can never be initialized.

## xss (1 rules)

### <a id="smg-xss-001"></a>`SMG-XSS-001` — Cross-Site Scripting (XSS) via unsanitized HTML/DOM sink
- **Severity:** `HIGH` | **Layer:** `xss`
- **Remediation:** Escape output contextually or sanitize HTML strictly (`DOMPurify`, `bluemonday`, `bleach.clean`, `ammonia`).

## zip (1 rules)

### <a id="smg-zip-001"></a>`SMG-ZIP-001` — Unchecked archive extraction path enables arbitrary file write (ZipSlip)
- **Severity:** `CRITICAL` | **Layer:** `zip`
- **Remediation:** Canonicalize every archive entry destination path, assert containment inside destination root, and bound extracted byte sizes.
