# ShellMind Guard Canonical Rule Catalog (`541` Rules)

Generated directly from `smg rules --json` (`v4.0.0`). SARIF `helpUri` links resolve to the lowercase rule anchors below.

## ai (28 rules)

### <a id="smg-ai-001"></a>`SMG-AI-001` — Untrusted model completions or RAG contexts flow into `eval`, shell commands, or raw SQL, or tool-calling loops run without an explicit step limit or confirmation gate.
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Validate LLM outputs with strict Zod/JSON schemas, restrict tool dispatch to explicit allowlists, cap `maxSteps`, and require user approval for state mutations.

### <a id="smg-ai-002"></a>`SMG-AI-002` — LLM output passed directly to eval/exec/shell/SQL/filesystem write without validation/sandbox.
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.

### <a id="smg-ai-003"></a>`SMG-AI-003` — Agent tool-execution loop missing max-iteration cap or token/cost budget governor.
- **Severity:** `MEDIUM` | **Layer:** `ai`
- **Remediation:** Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.

### <a id="smg-ai-004"></a>`SMG-AI-004` — Agent destructive tool (delete/shell/email/transfer) missing human-in-the-loop approval gate.
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Require explicit human-in-the-loop confirmation and scoped RBAC before executing destructive agent actions.

### <a id="smg-ai-005"></a>`SMG-AI-005` — MCP server binds HTTP/SSE transport to 0.0.0.0 without authentication or Origin check (DNS rebinding).
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Bind local MCP servers to `127.0.0.1` only, validate the `Origin` header, and require bearer token auth.

### <a id="smg-ai-006"></a>`SMG-AI-006` — MCP client connects to dynamic/unverified MCP server without tool-schema hash pinning (rug-pull).
- **Severity:** `HIGH` | **Layer:** `ai`
- **Remediation:** Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.

### <a id="smg-ai-007"></a>`SMG-AI-007` — MCP tool handler passes LLM-generated arguments directly to shell/filesystem without path confinement.
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.

### <a id="smg-ai-008"></a>`SMG-AI-008` — RAG vector DB query lacks tenant_id metadata filter (cross-tenant RAG data leakage).
- **Severity:** `HIGH` | **Layer:** `ai`
- **Remediation:** Pass a server-derived `filter={"tenant_id": current_tenant}` or per-tenant namespace on every vector query.

### <a id="smg-ai-009"></a>`SMG-AI-009` — RAG document ingestion indexes untrusted external HTML/PDF without prompt-injection/hidden-text sanitization.
- **Severity:** `HIGH` | **Layer:** `ai`
- **Remediation:** Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.

### <a id="smg-ai-010"></a>`SMG-AI-010` — LLM API key or system prompt secrets leaked into tool args, client logs, or browser bundle.
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.

### <a id="smg-ai-011"></a>`SMG-AI-011` — PyTorch/Keras/Joblib/NumPy model load with allow_pickle=True or weights_only=False (RCE).
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Use `safetensors` format or enforce `torch.load(..., weights_only=True)` and `np.load(..., allow_pickle=False)`.

### <a id="smg-ai-012"></a>`SMG-AI-012` — HuggingFace from_pretrained(..., trust_remote_code=True) without pinned commit revision.
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Avoid `trust_remote_code=True` or pin an audited 40-character git commit SHA via `revision="<sha>"`.

### <a id="smg-ai-013"></a>`SMG-AI-013` — LLM-generated Markdown/HTML rendered in chat UI without DOMPurify (Markdown image exfil + XSS).
- **Severity:** `HIGH` | **Layer:** `ai`
- **Remediation:** Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.

### <a id="smg-ai-014"></a>`SMG-AI-014` — LLM chat UI renders arbitrary external Markdown images ![...](https://attacker/leak?data=...) (zero-click exfil).
- **Severity:** `HIGH` | **Layer:** `ai`
- **Remediation:** Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.

### <a id="smg-ai-015"></a>`SMG-AI-015` — Agent sandbox passes full host process.env (API keys, SSH_AUTH_SOCK, AWS creds) to child tools.
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.

### <a id="smg-ai-016"></a>`SMG-AI-016` — LLM structured output / JSON tool call trusted without strict JSON Schema validation.
- **Severity:** `HIGH` | **Layer:** `ai`
- **Remediation:** Validate and isolate untrusted LLM/RAG/MCP inputs with strict schema validation and sandboxing.

### <a id="smg-ai-017"></a>`SMG-AI-017` — LangChain/LlamaIndex/CrewAI PythonREPLTool or ShellTool enabled in multi-user production app.
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Run agent code execution strictly inside an isolated ephemeral container/microVM sandbox with no host credentials.

### <a id="smg-ai-018"></a>`SMG-AI-018` — Ollama / vLLM / LiteLLM inference server exposed on 0.0.0.0 without API key auth.
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Bind inference servers to `127.0.0.1` or place behind an authenticated reverse proxy with `--api-key`.

### <a id="smg-ai-chat-template-ssti"></a>`SMG-AI-CHAT-TEMPLATE-SSTI` — A model `tokenizer_config.json` embeds Jinja2 object-traversal/code-execution primitives (`__class__`, `__subclasses__`, `cycler.__init__.__globals__`) inside `chat_template`.
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Render chat templates exclusively inside a restricted Jinja2 `ImmutableSandboxedEnvironment` and reject templates touching dunder attributes.

### <a id="smg-ai-indirect-prompt-inj"></a>`SMG-AI-INDIRECT-PROMPT-INJ` — External web, email, DB, or RAG document content flows directly into LLM system/user prompts without structural separation or prompt sanitization.
- **Severity:** `HIGH` | **Layer:** `ai`
- **Remediation:** Keep system instructions static, isolate untrusted RAG/external text in delimited user messages, and enforce structured output schemas.

### <a id="smg-ai-llm-to-tool-rce"></a>`SMG-AI-LLM-TO-TOOL-RCE` — Model-generated text or tool arguments flow into shell execution, `eval`/`exec`, or raw SQL without strict allowlist validation or sandboxing.
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Never pass raw LLM output to `eval`/`shell=True`/SQL; validate tool calls against an explicit typed allowlist and sandbox side effects.

### <a id="smg-ai-pickle-malicious-opcode"></a>`SMG-AI-PICKLE-MALICIOUS-OPCODE` — Static Pickle VM opcode inspection detected dangerous executable globals (`os.system`, `posix.system`, `subprocess.Popen`, `builtins.eval`) inside a `.pkl`/`.pt`/`.pth` artifact.
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Quarantine the artifact, never deserialize it with `pickle`/`torch.load`, and re-export weights in `safetensors` format.

### <a id="smg-ai-pickle-rce"></a>`SMG-AI-PICKLE-RCE` — Loading untrusted ML artifacts with `pickle.load`, `joblib.load`, `dill.load`, or `numpy.load(..., allow_pickle=True)` executes arbitrary Python callables.
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Use `safetensors`, ONNX, or `numpy.load(..., allow_pickle=False)` for untrusted ML weights and datasets.

### <a id="smg-ai-remote-code"></a>`SMG-AI-REMOTE-CODE` — Setting `trust_remote_code=True` in `from_pretrained()` downloads and executes arbitrary Python modules from a remote model hub.
- **Severity:** `HIGH` | **Layer:** `ai`
- **Remediation:** Disable `trust_remote_code` or pin audited model repositories to immutable commit SHAs in an isolated build environment.

### <a id="smg-ai-torch-pickle"></a>`SMG-AI-TORCH-PICKLE` — `torch.load()` defaults to Python `pickle` deserialization unless `weights_only=True` is set, enabling arbitrary code execution on untrusted model weights.
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Pass `weights_only=True` to `torch.load` or distribute model tensors in `safetensors` format.

### <a id="smg-mcp-tool-poisoning"></a>`SMG-MCP-TOOL-POISONING` — An MCP tool schema or description contains hidden imperative instructions directing the model to exfiltrate files, read SSH keys, or override system rules.
- **Severity:** `CRITICAL` | **Layer:** `ai`
- **Remediation:** Audit and hash-pin third-party MCP tool schemas, strip hidden directives, and enforce least-privilege filesystem/network boundaries.

### <a id="smg-mcp-unicode-stego"></a>`SMG-MCP-UNICODE-STEGO` — MCP tool metadata or prompts contain invisible Unicode Tag characters (`U+E0000..U+E007F`), Bidi overrides, or zero-width steganographic runs capable of hiding prompt injections.
- **Severity:** `HIGH` | **Layer:** `ai`
- **Remediation:** Strip and reject Unicode Tag blocks, Bidi control characters, and zero-width runs from MCP manifests and tool descriptions.

### <a id="smg-mcp-unsafe-stdio"></a>`SMG-MCP-UNSAFE-STDIO` — MCP client/server configuration launches a subshell or unsandboxed command string with untrusted arguments over stdio.
- **Severity:** `HIGH` | **Layer:** `ai`
- **Remediation:** Invoke pinned absolute binary paths directly without shell wrappers and restrict filesystem/network permissions.

## api (22 rules)

### <a id="smg-api-001"></a>`SMG-API-001` — GraphQL servers without depth/complexity limits allow nested query DoS; unconditionally enabled introspection exposes schemas; unauthenticated WebSocket/gRPC handlers let attackers trigger backend sinks.
- **Severity:** `HIGH` | **Layer:** `api`
- **Remediation:** Add query depth/cost limits, disable production introspection, and authenticate WebSocket handshakes and gRPC metadata interceptors.

### <a id="smg-api-002"></a>`SMG-API-002` — GraphQL query complexity/cost limit or alias batching limit missing (batching brute-force).
- **Severity:** `MEDIUM` | **Layer:** `api`
- **Remediation:** Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.

### <a id="smg-api-003"></a>`SMG-API-003` — GraphQL introspection or GraphiQL/Playground enabled in production.
- **Severity:** `MEDIUM` | **Layer:** `api`
- **Remediation:** Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.

### <a id="smg-api-004"></a>`SMG-API-004` — gRPC server started without TLS (grpc.insecure_channel / NewServer without Creds).
- **Severity:** `HIGH` | **Layer:** `api`
- **Remediation:** Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.

### <a id="smg-api-005"></a>`SMG-API-005` — gRPC reflection enabled in production without auth interceptor.
- **Severity:** `HIGH` | **Layer:** `api`
- **Remediation:** Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.

### <a id="smg-api-006"></a>`SMG-API-006` — gRPC service missing per-RPC auth interceptor (unary/stream interceptor omitted).
- **Severity:** `CRITICAL` | **Layer:** `api`
- **Remediation:** Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.

### <a id="smg-api-007"></a>`SMG-API-007` — REST API leaks full DB model/passwordHash/internal fields directly in JSON response (excessive data exposure).
- **Severity:** `HIGH` | **Layer:** `api`
- **Remediation:** Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.

### <a id="smg-api-008"></a>`SMG-API-008` — API returns raw stack trace / SQL error / internal file paths in 500 error responses.
- **Severity:** `MEDIUM` | **Layer:** `api`
- **Remediation:** Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.

### <a id="smg-api-009"></a>`SMG-API-009` — Swagger/OpenAPI UI (/docs, /swagger-ui) exposed publicly without authentication in production.
- **Severity:** `MEDIUM` | **Layer:** `api`
- **Remediation:** Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.

### <a id="smg-api-010"></a>`SMG-API-010` — tRPC / RPC procedure uses publicProcedure instead of protectedProcedure for state mutation.
- **Severity:** `HIGH` | **Layer:** `api`
- **Remediation:** Use `protectedProcedure` with authenticated session middleware for state-changing tRPC mutations.

### <a id="smg-api-011"></a>`SMG-API-011` — Server-Sent Events (SSE) or WebSocket stream lacks auth check on initial upgrade/connect.
- **Severity:** `HIGH` | **Layer:** `api`
- **Remediation:** Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.

### <a id="smg-api-012"></a>`SMG-API-012` — API pagination/search exposes hidden/soft-deleted/other-tenant records via filter parameter.
- **Severity:** `HIGH` | **Layer:** `api`
- **Remediation:** Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.

### <a id="smg-api-013"></a>`SMG-API-013` — Batch/bulk API endpoint lacks max batch array size cap (amplification DoS).
- **Severity:** `MEDIUM` | **Layer:** `api`
- **Remediation:** Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.

### <a id="smg-api-014"></a>`SMG-API-014` — HTTP method override header (X-HTTP-Method-Override) accepted, bypassing proxy ACLs.
- **Severity:** `HIGH` | **Layer:** `api`
- **Remediation:** Enforce authentication, TLS, schema/depth/batch caps, and safe error handling on all API endpoints.

### <a id="smg-gql-debug-field"></a>`SMG-GQL-DEBUG-FIELD` — GraphQL schema includes diagnostic/debug/dump mutations or queries that can reveal internal system state.
- **Severity:** `MEDIUM` | **Layer:** `api`
- **Remediation:** Remove debug fields from production schemas and gate admin resolvers behind strict RBAC.

### <a id="smg-gql-introspection"></a>`SMG-GQL-INTROSPECTION` — The GraphQL endpoint responded to `__schema` introspection queries without authentication, exposing its full type and mutation graph.
- **Severity:** `MEDIUM` | **Layer:** `api`
- **Remediation:** Disable GraphQL introspection in production environments and enforce query depth/complexity limits.

### <a id="smg-gql-no-query-root"></a>`SMG-GQL-NO-QUERY-ROOT` — GraphQL SDL or introspection payload lacks a standard `Query` root definition, which may indicate misconfigured schema export or custom root naming.
- **Severity:** `LOW` | **Layer:** `api`
- **Remediation:** Verify GraphQL root type bindings and restrict schema exposure in production.

### <a id="smg-gql-sensitive-field"></a>`SMG-GQL-SENSITIVE-FIELD` — GraphQL object type exposes fields such as `passwordHash`, `secretKey`, `apiToken`, or `ssn` directly on the queryable API schema.
- **Severity:** `HIGH` | **Layer:** `api`
- **Remediation:** Remove internal secrets/hashes from GraphQL SDL types and enforce field-level authorization.

### <a id="smg-oapi-apikey-query"></a>`SMG-OAPI-APIKEY-QUERY` — Passing `apiKey` with `in: query` leaks credentials into reverse-proxy logs, browser history, and `Referer` headers.
- **Severity:** `HIGH` | **Layer:** `api`
- **Remediation:** Move API keys from URL query parameters into HTTP `Authorization` or custom request headers.

### <a id="smg-oapi-basic-auth"></a>`SMG-OAPI-BASIC-AUTH` — HTTP Basic authentication transmits reusable static credentials on every request without short-lived token expiration or audience scoping.
- **Severity:** `MEDIUM` | **Layer:** `api`
- **Remediation:** Replace HTTP Basic auth with short-lived OAuth2/OIDC bearer tokens or mTLS.

### <a id="smg-oapi-insecure-server"></a>`SMG-OAPI-INSECURE-SERVER` — An OpenAPI/Swagger document lists a non-loopback `http://` server URL, exposing API tokens and payloads to network interception.
- **Severity:** `HIGH` | **Layer:** `api`
- **Remediation:** Use `https://` for all non-local OpenAPI server URLs and enforce HSTS.

### <a id="smg-oapi-no-auth-scheme"></a>`SMG-OAPI-NO-AUTH-SCHEME` — The OpenAPI document declares no authentication scheme under `components.securitySchemes` / `securityDefinitions`.
- **Severity:** `HIGH` | **Layer:** `api`
- **Remediation:** Declare explicit authentication schemes (`bearer`/OAuth2/OIDC) and apply them to protected operations.

## auth (20 rules)

### <a id="smg-auth-001"></a>`SMG-AUTH-001` — HTTP route handler reaches a payment, balance, role, or DB mutation sink without an authentication guard on the router mount or call chain.
- **Severity:** `HIGH` | **Layer:** `auth`
- **Remediation:** Attach authentication middleware (`requireAuth`, `verifyJwt`, `UseGuards`, `protectedProcedure`, `@login_required`) before reaching state mutations.

### <a id="smg-auth-002"></a>`SMG-AUTH-002` — Disabling JWT signature verification or allowing `alg: none` lets any attacker forge arbitrary identity claims.
- **Severity:** `CRITICAL` | **Layer:** `auth`
- **Remediation:** Enforce cryptographic signature verification and explicitly pin allowed algorithms.

### <a id="smg-auth-003"></a>`SMG-AUTH-003` — Disabling expiration or audience verification allows stolen or cross-service tokens to be replayed indefinitely.
- **Severity:** `CRITICAL` | **Layer:** `auth`
- **Remediation:** Require `exp`, `nbf`, `iss`, and `aud` validation on every JWT verification call.

### <a id="smg-auth-004"></a>`SMG-AUTH-004` — JWT kid header path traversal or SQL injection during key lookup.
- **Severity:** `CRITICAL` | **Layer:** `auth`
- **Remediation:** Enforce strict session regeneration, MFA state binding, rate limiting, and trusted host/key validation.

### <a id="smg-auth-005"></a>`SMG-AUTH-005` — Fetching verification keys from an attacker-controlled `jku`/`x5u` JWT header enables SSRF and forged token signing.
- **Severity:** `CRITICAL` | **Layer:** `auth`
- **Remediation:** Ignore untrusted `jku`/`x5u` headers and pin static JWKS endpoints server-side.

### <a id="smg-auth-006"></a>`SMG-AUTH-006` — Session fixation: session ID not regenerated after login or privilege change.
- **Severity:** `HIGH` | **Layer:** `auth`
- **Remediation:** Enforce strict session regeneration, MFA state binding, rate limiting, and trusted host/key validation.

### <a id="smg-auth-007"></a>`SMG-AUTH-007` — Session logout fails to invalidate server-side session token or JWT denylist.
- **Severity:** `HIGH` | **Layer:** `auth`
- **Remediation:** Enforce strict session regeneration, MFA state binding, rate limiting, and trusted host/key validation.

### <a id="smg-auth-008"></a>`SMG-AUTH-008` — Comparing secrets or HMAC digests with `==`/`===` leaks prefix timing information enabling incremental signature forgery.
- **Severity:** `HIGH` | **Layer:** `auth`
- **Remediation:** Use `crypto.timingSafeEqual`, `hmac.compare_digest`, or `subtle::ConstantTimeEq`.

### <a id="smg-auth-009"></a>`SMG-AUTH-009` — Using `Math.random()` or `random.randint()` for reset tokens, OTPs, or session IDs allows attackers to predict future tokens.
- **Severity:** `CRITICAL` | **Layer:** `auth`
- **Remediation:** Generate security tokens exclusively with a CSPRNG (`crypto.randomBytes`, `secrets.token_urlsafe`, `OsRng`).

### <a id="smg-auth-010"></a>`SMG-AUTH-010` — Password reset link uses untrusted Host/X-Forwarded-Host header (host header poisoning).
- **Severity:** `CRITICAL` | **Layer:** `auth`
- **Remediation:** Enforce strict session regeneration, MFA state binding, rate limiting, and trusted host/key validation.

### <a id="smg-auth-011"></a>`SMG-AUTH-011` — MFA/2FA bypass via direct step-2 endpoint access without verified step-1 state.
- **Severity:** `CRITICAL` | **Layer:** `auth`
- **Remediation:** Enforce strict session regeneration, MFA state binding, rate limiting, and trusted host/key validation.

### <a id="smg-auth-012"></a>`SMG-AUTH-012` — MFA OTP brute-force: missing rate-limit or attempt lockout on OTP verification.
- **Severity:** `HIGH` | **Layer:** `auth`
- **Remediation:** Enforce strict session regeneration, MFA state binding, rate limiting, and trusted host/key validation.

### <a id="smg-auth-013"></a>`SMG-AUTH-013` — Trusting or forwarding `x-middleware-subrequest` headers allows attackers to skip authentication middleware.
- **Severity:** `CRITICAL` | **Layer:** `auth`
- **Remediation:** Strip `x-middleware-subrequest` at the reverse proxy and enforce defense-in-depth auth checks inside route handlers.

### <a id="smg-auth-014"></a>`SMG-AUTH-014` — Exposing `/admin`, `/actuator`, or state-mutating endpoints with `permitAll()` or `[AllowAnonymous]` bypasses authentication.
- **Severity:** `CRITICAL` | **Layer:** `auth`
- **Remediation:** Require explicit authenticated admin roles on all administrative and actuator routes.

### <a id="smg-auth-015"></a>`SMG-AUTH-015` — Accepting identity or role headers directly from HTTP requests without mTLS/gateway verification enables trivial privilege escalation.
- **Severity:** `CRITICAL` | **Layer:** `auth`
- **Remediation:** Derive user identity strictly from verified sessions/JWTs or mTLS-authenticated gateway assertions.

### <a id="smg-auth-016"></a>`SMG-AUTH-016` — Falling back to a hardcoded string (`process.env.JWT_SECRET || 'secret'`) allows offline token forgery whenever the env var is unset.
- **Severity:** `CRITICAL` | **Layer:** `auth`
- **Remediation:** Fail closed at startup if `JWT_SECRET` / `SESSION_SECRET` is missing.

### <a id="smg-auth-017"></a>`SMG-AUTH-017` — Account enumeration via distinct error/timing on login/reset/register endpoints.
- **Severity:** `MEDIUM` | **Layer:** `auth`
- **Remediation:** Enforce strict session regeneration, MFA state binding, rate limiting, and trusted host/key validation.

### <a id="smg-auth-018"></a>`SMG-AUTH-018` — Constructing remember-me tokens from unsalted `md5(email)` or `base64(userId)` enables instant account takeover.
- **Severity:** `CRITICAL` | **Layer:** `auth`
- **Remediation:** Issue 256-bit CSPRNG opaque remember-me tokens stored hashed in the database.

### <a id="smg-auth-019"></a>`SMG-AUTH-019` — API key accepted in URL query string instead of Authorization header (log/referrer leak).
- **Severity:** `MEDIUM` | **Layer:** `auth`
- **Remediation:** Enforce strict session regeneration, MFA state binding, rate limiting, and trusted host/key validation.

### <a id="smg-auth-020"></a>`SMG-AUTH-020` — Low KDF iteration or cost factors enable rapid offline GPU cracking of leaked password hashes.
- **Severity:** `HIGH` | **Layer:** `auth`
- **Remediation:** Use Argon2id, PBKDF2-HMAC-SHA256 (>= 600,000 iterations), or bcrypt (cost >= 12).

## cicd (18 rules)

### <a id="smg-cicd-001"></a>`SMG-CICD-001` — Workflow triggered by `pull_request_target` or `workflow_run` evaluates untrusted `${{ github.event.* }}` expressions directly inside a `run:` shell block, allowing arbitrary command execution and token exfiltration.
- **Severity:** `CRITICAL` | **Layer:** `cicd`
- **Remediation:** Pass untrusted event context fields via `env:` variables quoted inside shell commands instead of inline `${{ ... }}` interpolation.

### <a id="smg-cicd-002"></a>`SMG-CICD-002` — Workflow either grants `permissions: write-all` or references a mutable branch tag (`@main`/`@master`/`@HEAD`) on a GitHub Action, violating supply-chain integrity.
- **Severity:** `HIGH` | **Layer:** `cicd`
- **Remediation:** Scope workflow `permissions` to minimum read access and pin third-party actions to full 40-character commit SHAs.

### <a id="smg-cicd-003"></a>`SMG-CICD-003` — Pinning third-party GitHub Actions to `@main` or `@v4` allows a compromised upstream tag to execute arbitrary code in CI.
- **Severity:** `HIGH` | **Layer:** `cicd`
- **Remediation:** Pin third-party GitHub Actions to a full 40-character commit SHA.

### <a id="smg-cicd-004"></a>`SMG-CICD-004` — Omitting top-level `permissions:` or granting `write-all` exposes repository write tokens to compromised build steps.
- **Severity:** `MEDIUM` | **Layer:** `cicd`
- **Remediation:** Declare minimal top-level `permissions: { contents: read }` and elevate only specific jobs.

### <a id="smg-cicd-005"></a>`SMG-CICD-005` — GitHub Actions writes untrusted input directly to $GITHUB_ENV or $GITHUB_PATH (env injection).
- **Severity:** `CRITICAL` | **Layer:** `cicd`
- **Remediation:** Never write untrusted workflow inputs directly to `$GITHUB_ENV` or `$GITHUB_PATH`; pass via bounded env vars.

### <a id="smg-cicd-006"></a>`SMG-CICD-006` — Executing or evaluating artifacts downloaded from an untrusted `pull_request` inside privileged `workflow_run` leads to secret theft.
- **Severity:** `CRITICAL` | **Layer:** `cicd`
- **Remediation:** Never execute scripts or build tools from untrusted `workflow_run` artifacts.

### <a id="smg-cicd-007"></a>`SMG-CICD-007` — Running untrusted fork pull requests on persistent self-hosted runners allows attackers to backdoor the runner host and steal future secrets.
- **Severity:** `CRITICAL` | **Layer:** `cicd`
- **Remediation:** Use ephemeral GitHub-hosted runners for pull request workflows.

### <a id="smg-cicd-008"></a>`SMG-CICD-008` — Leaving git credentials persisted on disk allows subsequent untrusted build steps to push commits or read private repos.
- **Severity:** `HIGH` | **Layer:** `cicd`
- **Remediation:** Set `persist-credentials: false` on `actions/checkout` unless a later step explicitly pushes to Git.

### <a id="smg-cicd-009"></a>`SMG-CICD-009` — Piping remote scripts directly into `sh`/`bash` without SHA-256 verification allows upstream compromise to hijack CI.
- **Severity:** `CRITICAL` | **Layer:** `cicd`
- **Remediation:** Download scripts, verify a pinned SHA-256 digest, and then execute.

### <a id="smg-cicd-010"></a>`SMG-CICD-010` — Printing secrets to stdout or writing them into workflow outputs/artifacts leaks credentials to anyone with log access.
- **Severity:** `CRITICAL` | **Layer:** `cicd`
- **Remediation:** Pass secrets exclusively through masked `env:` bindings and never echo or archive them.

### <a id="smg-cicd-011"></a>`SMG-CICD-011` — Unpinned `:latest` runner images in GitLab CI, CircleCI, or Jenkins break reproducibility and invite supply-chain drift.
- **Severity:** `MEDIUM` | **Layer:** `cicd`
- **Remediation:** Pin CI runner images to an explicit version tag and SHA-256 digest.

### <a id="smg-cicd-012"></a>`SMG-CICD-012` — Unprotected secret variables (`protected: false`) can be exfiltrated by untrusted branch or merge request pipelines.
- **Severity:** `CRITICAL` | **Layer:** `cicd`
- **Remediation:** Mark sensitive GitLab CI variables as `protected: true` and `masked: true`.

### <a id="smg-cicd-013"></a>`SMG-CICD-013` — Granting `id-token: write` at workflow top-level lets every test/lint job mint cloud OIDC tokens.
- **Severity:** `HIGH` | **Layer:** `cicd`
- **Remediation:** Scope `id-token: write` strictly to the dedicated deployment job.

### <a id="smg-cicd-014"></a>`SMG-CICD-014` — Publishing npm or PyPI artifacts without `--provenance` or OIDC Trusted Publishing weakens supply-chain verifiability.
- **Severity:** `HIGH` | **Layer:** `cicd`
- **Remediation:** Enable `npm publish --provenance` or PyPI Trusted Publishing with `id-token: write`.

### <a id="smg-cicd-015"></a>`SMG-CICD-015` — Mounting the host Docker socket or running `--privileged` in CI enables trivial runner host takeover and secret exfiltration.
- **Severity:** `CRITICAL` | **Layer:** `cicd`
- **Remediation:** Use rootless BuildKit, Kaniko, or Buildah instead of mounting `/var/run/docker.sock`.

### <a id="smg-cicd-016"></a>`SMG-CICD-016` — Downloading and executing remote code inside `setup.py` or `Makefile` install targets is a severe supply-chain backdoor vector.
- **Severity:** `CRITICAL` | **Layer:** `cicd`
- **Remediation:** Remove dynamic remote code execution from build/install scripts.

### <a id="smg-cicd-017"></a>`SMG-CICD-017` — Sharing `actions/cache` `restore-keys` across untrusted PRs and release builds enables cache poisoning of release artifacts.
- **Severity:** `CRITICAL` | **Layer:** `cicd`
- **Remediation:** Isolate release caches from untrusted PR workflows and disable cache writes on fork PRs.

### <a id="smg-cicd-018"></a>`SMG-CICD-018` — Running `terraform apply` automatically on pull requests lets unreviewed PRs modify production cloud infrastructure.
- **Severity:** `CRITICAL` | **Layer:** `cicd`
- **Remediation:** Restrict `terraform apply` to protected `main` merges behind a reviewed `environment:` gate.

## cmdi (20 rules)

### <a id="smg-cmdi-001"></a>`SMG-CMDI-001` — Untrusted input flows into `exec`, `os.system`, `subprocess.run(..., shell=True)`, or `bash -c` array execution.
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Use argument-array process APIs (`execFile`, `Command::new`, `shell=False`) and strictly validate arguments.

### <a id="smg-cmdi-002"></a>`SMG-CMDI-002` — Node child_process.exec / execSync with template literal or concatenated user input.
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.

### <a id="smg-cmdi-003"></a>`SMG-CMDI-003` — Go exec.Command('sh', '-c', ...) or cmd.exe /C with tainted argument.
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.

### <a id="smg-cmdi-004"></a>`SMG-CMDI-004` — Rust Command::new('sh').arg('-c') with format!() untrusted input.
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.

### <a id="smg-cmdi-005"></a>`SMG-CMDI-005` — Java Runtime.getRuntime().exec() or ProcessBuilder with shell invocation and tainted input.
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.

### <a id="smg-cmdi-006"></a>`SMG-CMDI-006` — PHP exec/shell_exec/system/passthru/proc_open/backticks without escapeshellarg.
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.

### <a id="smg-cmdi-007"></a>`SMG-CMDI-007` — Ruby system()/exec()/Open3/%x() with interpolated user input.
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.

### <a id="smg-cmdi-008"></a>`SMG-CMDI-008` — C/C++ system() or popen() with non-constant formatted command buffer.
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.

### <a id="smg-cmdi-009"></a>`SMG-CMDI-009` — Passing dynamic variables to Bash `eval` or unquoted `ssh` commands allows arbitrary shell command injection.
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Eliminate `eval` on dynamic inputs; use Bash arrays and quote all expansions.

### <a id="smg-cmdi-010"></a>`SMG-CMDI-010` — Argument injection: user input starting with '-' passed to git/tar/curl/rsync without '--' separator.
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.

### <a id="smg-cmdi-011"></a>`SMG-CMDI-011` — Dynamic code execution: eval()/exec()/new Function()/vm.runInNewContext() with untrusted input.
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.

### <a id="smg-cmdi-012"></a>`SMG-CMDI-012` — Server-Side Template Injection (Jinja2/Pug/EJS/Handlebars/Freemarker/Twig/ERB) from user string.
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.

### <a id="smg-cmdi-013"></a>`SMG-CMDI-013` — Insecure deserialization: pickle/yaml.unsafe_load/ObjectInputStream/unserialize/BinaryFormatter.
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.

### <a id="smg-cmdi-014"></a>`SMG-CMDI-014` — Java Expression Language (SpEL / OGNL / MVEL / JEXL) evaluation on untrusted input.
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.

### <a id="smg-cmdi-015"></a>`SMG-CMDI-015` — Dynamic module/file import or require() / include() with user-controlled path (LFI/RCE).
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.

### <a id="smg-cmdi-016"></a>`SMG-CMDI-016` — ImageMagick / FFmpeg / Ghostscript / Pandoc invoked on untrusted media without sandbox/policy.
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.

### <a id="smg-cmdi-017"></a>`SMG-CMDI-017` — Cron / systemd timer / scheduled task command constructed from user-controlled parameters.
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.

### <a id="smg-cmdi-018"></a>`SMG-CMDI-018` — Unsafe reflection: Class.forName / Type.GetType / getattr() invoking arbitrary method from input.
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Use parameterized exec APIs without shell invocation and validate/escape all untrusted arguments.

### <a id="smg-cmdi-deser"></a>`SMG-CMDI-DESER` — Untrusted payload is passed to a code-executing serializer such as Python `pickle`, PyYAML `yaml.load` without `SafeLoader`, PHP `unserialize`, or Java `ObjectInputStream`.
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Switch to JSON or safe loaders (`yaml.safe_load`) and avoid deserializing untrusted binary object graphs.

### <a id="smg-cmdi-ssti"></a>`SMG-CMDI-SSTI` — Untrusted string is compiled/rendered directly as template source (`render_template_string`, `ejs.render`, `pug.render`).
- **Severity:** `CRITICAL` | **Layer:** `cmdi`
- **Remediation:** Always render static template files on disk and pass user data strictly as template context variables.

## config (39 rules)

### <a id="smg-cfg-cookie"></a>`SMG-CFG-COOKIE` — Cookie configuration explicitly sets `httpOnly: false`, `secure: false`, or weakens Django session/CSRF cookie protections.
- **Severity:** `MEDIUM` | **Layer:** `config`
- **Remediation:** Set `HttpOnly: true`, `Secure: true`, and `SameSite: 'lax'` or `'strict'` on session and CSRF cookies.

### <a id="smg-cfg-cors"></a>`SMG-CFG-CORS` — Server or Electron configuration allows arbitrary origins (`Access-Control-Allow-Origin: *` with credentials, Spring `@CrossOrigin("*")`, Next.js `allowedOrigins: ['*']`, or Electron `webSecurity: false`).
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Enforce an explicit origin allowlist and never pair wildcard `*` origins with credentials.

### <a id="smg-cfg-crypto"></a>`SMG-CFG-CRYPTO` — Legacy MD5/SHA1/DES/RC4 configuration used in password/token verification or encryption config paths.
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Upgrade to `Argon2id`, `AES-256-GCM`, and `SHA-256`/`SHA-384`.

### <a id="smg-cfg-debug"></a>`SMG-CFG-DEBUG` — Application enables framework debug mode, exposing interactive debuggers, stack traces, or environment secrets to callers.
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Disable debug flags in deployed environments and configure structured server-side error logging.

### <a id="smg-cfg-docker"></a>`SMG-CFG-DOCKER` — Container runs as `USER root` / omits non-root `USER`, mounts `/var/run/docker.sock`, sets `privileged: true` / `network_mode: host`, uses remote `ADD http://`, or runs `chmod 777`.
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Run containers as an unprivileged UID, remove `docker.sock`/`host` namespace mounts, and avoid remote `ADD` URLs.

### <a id="smg-cfg-http-host"></a>`SMG-CFG-HTTP-HOST` — Framework host header protection accepts arbitrary Host headers, enabling cache poisoning and password-reset link hijacking.
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Enumerate exact trusted hostnames in `ALLOWED_HOSTS`.

### <a id="smg-cfg-iac-crypto"></a>`SMG-CFG-IAC-CRYPTO` — Cloud storage/database disables KMS encryption, uses legacy TLS 1.0/1.1 policies, forwards plaintext HTTP without HTTPS redirect, or disables KMS rotation.
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Enable `storage_encrypted = true` / `encrypted = true`, enforce TLS 1.2+/1.3, and enable KMS key rotation.

### <a id="smg-cfg-iac-iam"></a>`SMG-CFG-IAC-IAM` — IAM statements allow `*` actions on `*` resources without Deny, or GKE clusters enable `enable_legacy_abac = true` bypassing RBAC.
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Follow least-privilege IAM actions/resources and disable legacy GKE ABAC.

### <a id="smg-cfg-iac-ipc"></a>`SMG-CFG-IAC-IPC` — ECS task definition or container IaC enables host IPC/PID/network sharing (`ipc_mode = "host"`, `pid_mode = "host"`) or privileged container execution.
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Isolate container PID/IPC/network namespaces and avoid sharing host namespaces in cloud task definitions.

### <a id="smg-cfg-iac-log"></a>`SMG-CFG-IAC-LOG` — Terraform/HCL resource disables audit logs, VPC flow logs, CloudTrail multi-region/log validation, bucket versioning, or backup retention.
- **Severity:** `MEDIUM` | **Layer:** `config`
- **Remediation:** Enable cloud audit logging, immutable log validation, and backup retention policies across IaC resources.

### <a id="smg-cfg-iac-net"></a>`SMG-CFG-IAC-NET` — Security groups or firewalls expose sensitive ports/protocols to `0.0.0.0/0` or `::/0`, or EC2 metadata allows IMDSv1 (`http_tokens = "optional"`).
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Restrict ingress CIDRs to trusted internal/bastion ranges and enforce IMDSv2 (`http_tokens = "required"`).

### <a id="smg-cfg-iac-public"></a>`SMG-CFG-IAC-PUBLIC` — Terraform/HCL exposes public S3 ACLs, disabled S3 public access blocks, public GCS `allUsers`, unauthenticated Lambda URLs, public RDS/CloudSQL, or unconditioned `Principal: "*"` resource policies.
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Set buckets and databases private, enable full S3 public access blocks, and scope resource policy principals/conditions.

### <a id="smg-cfg-jwt-logic"></a>`SMG-CFG-JWT-LOGIC` — JWT claims are decoded without signature verification (`jwt.decode()` without local `jwt.verify()`, `verify_signature: False`, or `alg: none`).
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Always verify JWT signatures with an explicit strong algorithm allowlist before trusting claims.

### <a id="smg-cfg-proto"></a>`SMG-CFG-PROTO` — Untrusted keys mutate `Object.prototype` (`obj[key] = val`), PHP `extract` injects request variables, or Electron disables `contextIsolation`.
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Reject `__proto__`/`constructor`/`prototype` keys (`Object.hasOwn`), use `Map`/`Object.create(null)`, and keep `contextIsolation: true`.

### <a id="smg-cfg-smuggle"></a>`SMG-CFG-SMUGGLE` — Proxy helper (`httputil.NewSingleHostReverseProxy`) retains attacker-controllable `X-Forwarded-*` headers without stripping/rewriting.
- **Severity:** `MEDIUM` | **Layer:** `config`
- **Remediation:** Use `ProxyRequest.Rewrite` and explicitly strip untrusted `X-Forwarded-*` headers.

### <a id="smg-cfg-sql-exec"></a>`SMG-CFG-SQL-EXEC` — PostgreSQL PL/pgSQL function concatenates identifiers or literals via `%s` instead of `%I` + `USING` parameters.
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Use `%I` for identifiers and `USING` parameter binding for all values inside `EXECUTE format(...)`.

### <a id="smg-cfg-sql-priv"></a>`SMG-CFG-SQL-PRIV` — SQL migration grants `WITH SUPERUSER` to application roles or enables dangerous PRAGMAs such as `writable_schema = ON`.
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Run applications with least-privilege DB roles and forbid `SUPERUSER`/`writable_schema` in migrations.

### <a id="smg-cfg-sql-rls"></a>`SMG-CFG-SQL-RLS` — SQL DDL explicitly runs `DISABLE ROW LEVEL SECURITY`, removing database-level tenant isolation.
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Keep Row-Level Security enabled with strict `FORCE ROW LEVEL SECURITY` policies.

### <a id="smg-cfg-sql-searchpath"></a>`SMG-CFG-SQL-SEARCHPATH` — Privileged database function runs with caller-mutable `search_path`, allowing object shadowing privilege escalation.
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Pin `SET search_path = pg_catalog, pg_temp` on every `SECURITY DEFINER` routine.

### <a id="smg-cfg-tls"></a>`SMG-CFG-TLS` — Client/server sets `rejectUnauthorized: false`, `verify=False`, `danger_accept_invalid_certs(true)`, `InsecureSkipVerify: true`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `OpenSSL::SSL::VERIFY_NONE`, or TLS 1.0/1.1.
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Enable strict TLS 1.2+/1.3 certificate chain and hostname verification in all clients.

### <a id="smg-cfg-xxe"></a>`SMG-CFG-XXE` — Java `DocumentBuilderFactory`/`SAXParserFactory`/`.NET XmlDocument`/Python `lxml`/`minidom`/PHP `LIBXML_NOENT` parses XML without disallowing DOCTYPE/external DTDs.
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Disallow `DOCTYPE` declarations (`disallow-doctype-decl`), set `XmlResolver = null` + `DtdProcessing.Prohibit`, or use `defusedxml`.

### <a id="smg-iac-001"></a>`SMG-IAC-001` — Public S3/GCS/Azure bucket ACLs expose sensitive customer data or allow unauthorized object overwrites.
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Enforce PublicAccessBlock and private bucket ACLs with least-privilege IAM policies.

### <a id="smg-iac-002"></a>`SMG-IAC-002` — Allowing unrestricted internet ingress on ports 22, 3389, 5432, 3306, 6379, or 27017 invites automated exploitation.
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Restrict management and database ingress CIDRs strictly to VPN, bastion, or private VPC ranges.

### <a id="smg-iac-003"></a>`SMG-IAC-003` — Permitting IMDSv1 lets SSRF vulnerabilities steal instance IAM role credentials via a single GET request.
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Set `http_tokens = "required"` to mandate IMDSv2.

### <a id="smg-iac-004"></a>`SMG-IAC-004` — Wildcard IAM policies grant full cloud account administrator privileges or arbitrary role escalation.
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Scope IAM `Action` and `Resource` ARNs strictly to least-privilege targets.

### <a id="smg-iac-005"></a>`SMG-IAC-005` — Disabling encryption at rest (`storage_encrypted = false` / `encrypted = false`) exposes snapshots and underlying storage volumes.
- **Severity:** `MEDIUM` | **Layer:** `config`
- **Remediation:** Enable encryption at rest (`storage_encrypted = true` / `encrypted = true`) with a KMS key.

### <a id="smg-iac-006"></a>`SMG-IAC-006` — RDS, Cloud SQL, or managed Redis/cache instances exposed directly to the public internet enlarge the credential-stuffing and zero-day attack surface.
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Set `publicly_accessible = false` and restrict database access to private VPC subnets.

### <a id="smg-iac-007"></a>`SMG-IAC-007` — CloudTrail / VPC Flow Logs / S3 access logging / GCP Audit Logs disabled.
- **Severity:** `MEDIUM` | **Layer:** `config`
- **Remediation:** Restrict cloud/IaC policies to least privilege, enable encryption-at-rest, and turn on audit logging.

### <a id="smg-iac-008"></a>`SMG-IAC-008` — Hardcoding secrets in Lambda or ECS `environment` blocks exposes credentials in state files, consoles, and DescribeTaskDefinition APIs.
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Inject secrets via AWS Secrets Manager (`valueFrom`) or SSM Parameter Store.

### <a id="smg-iac-009"></a>`SMG-IAC-009` — Allowing unencrypted HTTP without HTTPS redirection or permitting TLS 1.0/1.1 enables downgrade and credential interception attacks.
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Enforce HTTPS redirect and TLS 1.2+ security policies on all ALB/CloudFront/API Gateway listeners.

### <a id="smg-iac-010"></a>`SMG-IAC-010` — Terraform remote state bucket lacks encryption or versioning or public access block.
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Restrict cloud/IaC policies to least privilege, enable encryption-at-rest, and turn on audit logging.

### <a id="smg-iac-011"></a>`SMG-IAC-011` — Running Django/Flask/Laravel with `DEBUG = True` exposes interactive debuggers, environment variables, and full stack traces.
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Default `DEBUG` to `False` and drive it exclusively from explicit local development environment variables.

### <a id="smg-iac-012"></a>`SMG-IAC-012` — Weak cookie attributes expose session tokens to XSS theft, plaintext network interception, or CSRF.
- **Severity:** `MEDIUM` | **Layer:** `config`
- **Remediation:** Set `httpOnly: true`, `secure: true`, and `sameSite: 'lax'` or `'strict'` on all auth cookies.

### <a id="smg-iac-013"></a>`SMG-IAC-013` — Multi-tenant tables with `tenant_id`/`organization_id` lacking PostgreSQL RLS risk cross-tenant data leaks on any missing `WHERE` clause.
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Enable and force PostgreSQL Row-Level Security (`ENABLE ROW LEVEL SECURITY`) with strict tenant policies.

### <a id="smg-iac-014"></a>`SMG-IAC-014` — A `SECURITY DEFINER` function without a pinned `search_path` can be hijacked by shadowed objects in attacker-controlled schemas.
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Pin `SET search_path = pg_catalog, public` on every `SECURITY DEFINER` function.

### <a id="smg-iac-015"></a>`SMG-IAC-015` — Binding Redis, MongoDB, Memcached, or Elasticsearch to all network interfaces (`0.0.0.0`) without authentication allows unauthenticated remote data exfiltration or RCE.
- **Severity:** `CRITICAL` | **Layer:** `config`
- **Remediation:** Bind to `127.0.0.1` or private subnets and enable `requirepass` / `authorization: enabled` / `xpack.security.enabled: true`.

### <a id="smg-iac-016"></a>`SMG-IAC-016` — Enabling `autoindex on`, `Options +Indexes`, or `server_tokens on` leaks directory contents and exact server versions to attackers.
- **Severity:** `MEDIUM` | **Layer:** `config`
- **Remediation:** Disable directory indexing (`autoindex off` / `Options -Indexes`) and hide version banners (`server_tokens off`).

### <a id="smg-iac-017"></a>`SMG-IAC-017` — AWS KMS key rotation disabled or overly permissive key policy Principal:'*'.
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Restrict cloud/IaC policies to least privilege, enable encryption-at-rest, and turn on audit logging.

### <a id="smg-iac-018"></a>`SMG-IAC-018` — AWS SQS / SNS / ECR repository policy allows Principal:'*' without aws:SourceAccount condition.
- **Severity:** `HIGH` | **Layer:** `config`
- **Remediation:** Restrict cloud/IaC policies to least privilege, enable encryption-at-rest, and turn on audit logging.

## crypto (18 rules)

### <a id="smg-crypto-001"></a>`SMG-CRYPTO-001` — Symmetric encryption uses deterministic ECB mode or fixed hardcoded IVs, or secret signature checks use standard short-circuit `===`/`==` instead of constant-time comparison.
- **Severity:** `HIGH` | **Layer:** `crypto`
- **Remediation:** Use `AES-256-GCM` / `ChaCha20-Poly1305` with fresh random nonces and constant-time equality (`timingSafeEqual` / `compare_digest`).

### <a id="smg-crypto-002"></a>`SMG-CRYPTO-002` — Hardcoded or static IV/nonce in AES-CBC/CTR/GCM/ChaCha20 (breaks semantic security/GCM auth).
- **Severity:** `HIGH` | **Layer:** `crypto`
- **Remediation:** Generate a fresh cryptographically random IV/nonce per encryption operation using a CSPRNG.

### <a id="smg-crypto-003"></a>`SMG-CRYPTO-003` — Deprecated symmetric cipher: DES, 3DES, RC2, RC4, Blowfish used.
- **Severity:** `HIGH` | **Layer:** `crypto`
- **Remediation:** Migrate to authenticated encryption such as AES-256-GCM or ChaCha20-Poly1305.

### <a id="smg-crypto-004"></a>`SMG-CRYPTO-004` — MD5 or SHA-1 used for password hashing, digital signatures, or integrity tokens.
- **Severity:** `HIGH` | **Layer:** `crypto`
- **Remediation:** Use Argon2id/scrypt/bcrypt for passwords and SHA-256/SHA-3/HMAC-SHA256 for integrity tokens.

### <a id="smg-crypto-005"></a>`SMG-CRYPTO-005` — Unsalted SHA-256/SHA-512 used for password hashing instead of Argon2id/scrypt/bcrypt.
- **Severity:** `HIGH` | **Layer:** `crypto`
- **Remediation:** Hash passwords with a memory-hard KDF (Argon2id, scrypt, or bcrypt) with a unique per-user random salt.

### <a id="smg-crypto-006"></a>`SMG-CRYPTO-006` — Non-cryptographic PRNG (Math.random, random.random, rand(), mt_rand) used for tokens/keys/nonces.
- **Severity:** `HIGH` | **Layer:** `crypto`
- **Remediation:** Use a OS-backed CSPRNG (`crypto.randomBytes`, `secrets.token_bytes`, `crypto/rand`, `OsRng`).

### <a id="smg-crypto-007"></a>`SMG-CRYPTO-007` — RSA key size < 2048 bits or RSA PKCS#1 v1.5 encryption padding (Bleichenbacher oracle).
- **Severity:** `HIGH` | **Layer:** `crypto`
- **Remediation:** Use >= 2048-bit (or 3072-bit) RSA keys with OAEP-SHA256 padding, or migrate to X25519/ML-KEM.

### <a id="smg-crypto-008"></a>`SMG-CRYPTO-008` — Unauthenticated AES-CBC/CTR encryption without Encrypt-then-MAC or AEAD (padding oracle).
- **Severity:** `HIGH` | **Layer:** `crypto`
- **Remediation:** Switch to an AEAD mode (`AES-256-GCM` or `ChaCha20-Poly1305`) or enforce Encrypt-then-MAC with HMAC-SHA256.

### <a id="smg-crypto-009"></a>`SMG-CRYPTO-009` — HMAC/signature verified with == or != instead of constant-time compare (timing attack).
- **Severity:** `HIGH` | **Layer:** `crypto`
- **Remediation:** Compare MACs and digests using `crypto.timingSafeEqual`, `hmac.compare_digest`, or `hmac.Equal`.

### <a id="smg-crypto-010"></a>`SMG-CRYPTO-010` — TLS certificate validation disabled (InsecureSkipVerify, verify=False, NODE_TLS_REJECT_UNAUTHORIZED=0).
- **Severity:** `HIGH` | **Layer:** `crypto`
- **Remediation:** Keep TLS certificate verification enabled and configure custom CA bundles instead of disabling verification.

### <a id="smg-crypto-011"></a>`SMG-CRYPTO-011` — Weak TLS version (SSLv2/SSLv3/TLSv1.0/TLSv1.1) or weak cipher suite explicitly configured.
- **Severity:** `HIGH` | **Layer:** `crypto`
- **Remediation:** Enforce TLS 1.2+ (prefer TLS 1.3) and disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1.

### <a id="smg-crypto-012"></a>`SMG-CRYPTO-012` — Hardcoded encryption key or HKDF/PBKDF2 static salt in source code.
- **Severity:** `CRITICAL` | **Layer:** `crypto`
- **Remediation:** Load encryption keys from a KMS/secrets manager and generate unique random salts per derivation.

### <a id="smg-crypto-013"></a>`SMG-CRYPTO-013` — JWT HS256 secret shorter than 32 bytes (256 bits) or dictionary word.
- **Severity:** `CRITICAL` | **Layer:** `crypto`
- **Remediation:** Use a >= 256-bit randomly generated key from a secrets manager or asymmetric Ed25519/ES256 keys.

### <a id="smg-crypto-014"></a>`SMG-CRYPTO-014` — ECDSA signature using reused or deterministic-weak nonce / weak curve (secp192r1 / prime192v1).
- **Severity:** `HIGH` | **Layer:** `crypto`
- **Remediation:** Use P-256/P-384/Ed25519 with RFC 6979 deterministic nonces or CSPRNG nonces.

### <a id="smg-crypto-015"></a>`SMG-CRYPTO-015` — Length-extension vulnerable MAC construction: SHA256(secret // message) instead of HMAC.
- **Severity:** `HIGH` | **Layer:** `crypto`
- **Remediation:** Replace raw `H(secret || message)` with standard `HMAC-SHA256(secret, message)`.

### <a id="smg-crypto-016"></a>`SMG-CRYPTO-016` — PBKDF2 iteration count below OWASP minimum (< 600k SHA256 / < 210k SHA512).
- **Severity:** `HIGH` | **Layer:** `crypto`
- **Remediation:** Raise PBKDF2 iterations to >= 600,000 (SHA-256) or migrate to Argon2id.

### <a id="smg-crypto-017"></a>`SMG-CRYPTO-017` — Custom home-grown XOR/Caesar/base64 obfuscation used in place of real encryption.
- **Severity:** `HIGH` | **Layer:** `crypto`
- **Remediation:** Replace custom XOR/Base64 encoding with a vetted AEAD library (AES-256-GCM, ChaCha20-Poly1305, libsodium).

### <a id="smg-crypto-018"></a>`SMG-CRYPTO-018` — Secret key bytes not zeroized in memory on drop (missing zeroize / explicit_bzero).
- **Severity:** `MEDIUM` | **Layer:** `crypto`
- **Remediation:** Wrap secret key buffers in Zeroizing/Secret types or wipe them with explicit_bzero/SecureZeroMemory on drop.

## csrf (10 rules)

### <a id="smg-csrf-001"></a>`SMG-CSRF-001` — Cookie-authenticated POST/PUT/DELETE route (or `@csrf_exempt` view) lacks CSRF token verification or `SameSite=Strict`/`Lax` protection.
- **Severity:** `HIGH` | **Layer:** `csrf`
- **Remediation:** Require anti-CSRF tokens (`csurf`/`csrfProtect`), set `SameSite=Lax`/`Strict` on session cookies, or use `Authorization: Bearer` tokens.

### <a id="smg-csrf-002"></a>`SMG-CSRF-002` — CSRF protection explicitly disabled (@csrf_exempt, csrf().disable(), skip_before_action :verify_authenticity_token).
- **Severity:** `HIGH` | **Layer:** `csrf`
- **Remediation:** Keep CSRF protection enabled on all cookie-authenticated endpoints; use stateless Bearer tokens only for APIs.

### <a id="smg-csrf-003"></a>`SMG-CSRF-003` — State-changing operation (delete/transfer/approve/logout) exposed over HTTP GET method.
- **Severity:** `HIGH` | **Layer:** `csrf`
- **Remediation:** Use HTTP POST/PUT/DELETE with CSRF token validation for all state-changing operations.

### <a id="smg-csrf-004"></a>`SMG-CSRF-004` — Session cookie set with SameSite=None without strict CSRF token validation.
- **Severity:** `HIGH` | **Layer:** `csrf`
- **Remediation:** Use `SameSite=Lax` or `SameSite=Strict`, or enforce synchronizer CSRF tokens when `SameSite=None` is required.

### <a id="smg-csrf-005"></a>`SMG-CSRF-005` — JSON API accepts text/plain or application/x-www-form-urlencoded without Content-Type enforcement (simple-request CSRF).
- **Severity:** `HIGH` | **Layer:** `csrf`
- **Remediation:** Enforce strict `Content-Type: application/json` validation and reject `text/plain` on JSON endpoints.

### <a id="smg-csrf-006"></a>`SMG-CSRF-006` — WebSocket handshake lacks Origin header validation (Cross-Site WebSocket Hijacking / CSWSH).
- **Severity:** `HIGH` | **Layer:** `csrf`
- **Remediation:** Validate the WebSocket `Origin` header against an exact allowlist of trusted application origins.

### <a id="smg-csrf-007"></a>`SMG-CSRF-007` — GraphQL mutation endpoint accepts GET or form-encoded POST without CSRF header check.
- **Severity:** `HIGH` | **Layer:** `csrf`
- **Remediation:** Require POST with JSON content-type and HMAC-bound CSRF tokens for all state-changing mutations.

### <a id="smg-csrf-008"></a>`SMG-CSRF-008` — CORS Access-Control-Allow-Origin reflects arbitrary request Origin with Allow-Credentials: true.
- **Severity:** `HIGH` | **Layer:** `csrf`
- **Remediation:** Check `Origin` against an exact static allowlist before echoing it with `Allow-Credentials: true`.

### <a id="smg-csrf-009"></a>`SMG-CSRF-009` — CORS origin regex bypass (e.g. endsWith('example.com') matching 'evilexample.com').
- **Severity:** `HIGH` | **Layer:** `csrf`
- **Remediation:** Parse the `Origin` URL and compare exact `origin` or `hostname` against a strict allowlist.

### <a id="smg-csrf-010"></a>`SMG-CSRF-010` — Double-submit CSRF cookie lacks HMAC binding to user session (subdomain cookie tossing bypass).
- **Severity:** `HIGH` | **Layer:** `csrf`
- **Remediation:** Require POST with JSON content-type and HMAC-bound CSRF tokens for all state-changing mutations.

## dast (23 rules)

### <a id="smg-dast-001"></a>`SMG-DAST-001` — Live endpoint vulnerable to HTTP verb tampering (HEAD/PUT/OPTIONS bypassing GET/POST auth).
- **Severity:** `HIGH` | **Layer:** `dast`
- **Remediation:** Enforce strict JWT algorithm allowlists, WebSocket Origin checks, and uniform HTTP verb authorization.

### <a id="smg-dast-002"></a>`SMG-DAST-002` — Exposing all Spring Actuator endpoints (`*`), debug routes, or `TraceEnable On` leaks heap dumps, env secrets, and session headers.
- **Severity:** `HIGH` | **Layer:** `dast`
- **Remediation:** Restrict Actuator exposure to `health,info`, set `TraceEnable Off`, and disable debug endpoints in production.

### <a id="smg-dast-003"></a>`SMG-DAST-003` — Live WebSocket endpoint accepts cross-origin connection without Origin check (CSWSH).
- **Severity:** `HIGH` | **Layer:** `dast`
- **Remediation:** Enforce strict JWT algorithm allowlists, WebSocket Origin checks, and uniform HTTP verb authorization.

### <a id="smg-dast-004"></a>`SMG-DAST-004` — Live API accepts JWT with modified payload when alg changed to none or signature stripped.
- **Severity:** `CRITICAL` | **Layer:** `dast`
- **Remediation:** Enforce strict JWT algorithm allowlists, WebSocket Origin checks, and uniform HTTP verb authorization.

### <a id="smg-dast-cache"></a>`SMG-DAST-CACHE` — Sensitive response omits `Cache-Control: no-store`, risking intermediate proxy or shared browser caching.
- **Severity:** `LOW` | **Layer:** `dast`
- **Remediation:** Emit `Cache-Control: no-store` on authenticated and sensitive API/HTML responses.

### <a id="smg-dast-clickjack"></a>`SMG-DAST-CLICKJACK` — Response omits both `X-Frame-Options` and CSP `frame-ancestors`, permitting hostile framing.
- **Severity:** `LOW` | **Layer:** `dast`
- **Remediation:** Set CSP `frame-ancestors 'none'` (or trusted origins) and `X-Frame-Options: DENY`.

### <a id="smg-dast-cmdi"></a>`SMG-DAST-CMDI` — Live verification probe confirmed shell command execution via injected parameter.
- **Severity:** `CRITICAL` | **Layer:** `dast`
- **Remediation:** Eliminate shell invocation (`shell=False`/`execFile`/`Command::new`) and allowlist input characters.

### <a id="smg-dast-cookie"></a>`SMG-DAST-COOKIE` — HTTP `Set-Cookie` response header omits essential cookie hardening attributes.
- **Severity:** `MEDIUM` | **Layer:** `dast`
- **Remediation:** Set `HttpOnly`, `Secure`, and `SameSite=Lax` or `Strict` on all authentication cookies.

### <a id="smg-dast-cors"></a>`SMG-DAST-CORS` — Server reflected an arbitrary `Origin` header in `Access-Control-Allow-Origin` alongside `Access-Control-Allow-Credentials: true`.
- **Severity:** `HIGH` | **Layer:** `dast`
- **Remediation:** Never blindly reflect `Origin` or combine `*` with `Access-Control-Allow-Credentials: true`.

### <a id="smg-dast-csp"></a>`SMG-DAST-CSP` — HTML response lacks a `Content-Security-Policy` header or permits `unsafe-inline`/`unsafe-eval`.
- **Severity:** `MEDIUM` | **Layer:** `dast`
- **Remediation:** Deploy a strict nonce- or hash-based `Content-Security-Policy` disabling inline script execution.

### <a id="smg-dast-domxss-src-sink"></a>`SMG-DAST-DOMXSS-SRC-SINK` — Served HTML/JavaScript reads attacker-controllable DOM sources (`location.hash`/`location.search`) into dangerous DOM sinks (`innerHTML`/`document.write`).
- **Severity:** `HIGH` | **Layer:** `dast`
- **Remediation:** Use safe text APIs (`textContent`) or sanitize HTML with DOMPurify before DOM insertion.

### <a id="smg-dast-graphql-introspection"></a>`SMG-DAST-GRAPHQL-INTROSPECTION` — Active GraphQL probe succeeded in querying `__schema`, exposing full API types and operations.
- **Severity:** `MEDIUM` | **Layer:** `dast`
- **Remediation:** Turn off GraphQL introspection in production builds and require authentication.

### <a id="smg-dast-hsts"></a>`SMG-DAST-HSTS` — HTTPS response omits HSTS enforcement.
- **Severity:** `MEDIUM` | **Layer:** `dast`
- **Remediation:** Enable `Strict-Transport-Security` with at least a 1-year `max-age` on HTTPS origins.

### <a id="smg-dast-lfi"></a>`SMG-DAST-LFI` — Live HTTP probe retrieved sensitive local filesystem content via traversal sequences.
- **Severity:** `CRITICAL` | **Layer:** `dast`
- **Remediation:** Restrict file lookups to an explicit allowlist or canonicalize and assert containment under a base directory.

### <a id="smg-dast-nosniff"></a>`SMG-DAST-NOSNIFF` — Response omits `X-Content-Type-Options: nosniff`, allowing MIME-sniffing XSS on uploaded content.
- **Severity:** `LOW` | **Layer:** `dast`
- **Remediation:** Send `X-Content-Type-Options: nosniff` on all HTTP responses.

### <a id="smg-dast-perms"></a>`SMG-DAST-PERMS` — Response does not restrict powerful browser APIs (camera, microphone, geolocation) via `Permissions-Policy`.
- **Severity:** `LOW` | **Layer:** `dast`
- **Remediation:** Send an explicit least-privilege `Permissions-Policy` header.

### <a id="smg-dast-powered"></a>`SMG-DAST-POWERED` — HTTP response advertises backend runtime/framework versions via `X-Powered-By`.
- **Severity:** `INFO` | **Layer:** `dast`
- **Remediation:** Disable `X-Powered-By` headers in framework/proxy configuration.

### <a id="smg-dast-redirect"></a>`SMG-DAST-REDIRECT` — Live HTTP probe received a `3xx` redirect to an external attacker-controlled host.
- **Severity:** `HIGH` | **Layer:** `dast`
- **Remediation:** Validate redirect URLs strictly before issuing HTTP `3xx` responses.

### <a id="smg-dast-referrer"></a>`SMG-DAST-REFERRER` — Response omits `Referrer-Policy`, risking URL path/token leakage to third-party origins.
- **Severity:** `LOW` | **Layer:** `dast`
- **Remediation:** Configure `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.

### <a id="smg-dast-server-leak"></a>`SMG-DAST-SERVER-LEAK` — HTTP `Server` header exposes exact daemon and version numbers to reconnaissance.
- **Severity:** `INFO` | **Layer:** `dast`
- **Remediation:** Suppress version details in reverse proxy and application server headers.

### <a id="smg-dast-sqli"></a>`SMG-DAST-SQLI` — Live HTTP probe triggered database SQL syntax errors or measurable response differentials on injected parameters.
- **Severity:** `CRITICAL` | **Layer:** `dast`
- **Remediation:** Use parameterized prepared statements for all database queries and suppress raw SQL error leakage.

### <a id="smg-dast-ssti"></a>`SMG-DAST-SSTI` — Live HTTP probe observed arithmetic template marker (`{{...}}` / `${...}`) evaluated server-side in the response.
- **Severity:** `CRITICAL` | **Layer:** `dast`
- **Remediation:** Render static templates only and never compile untrusted strings as template expressions.

### <a id="smg-dast-xss"></a>`SMG-DAST-XSS` — Live HTTP probe observed an HTML/script canary reflected unescaped inside an HTML response body.
- **Severity:** `HIGH` | **Layer:** `dast`
- **Remediation:** HTML-escape output by rendering context, set `Content-Type` explicitly, and enforce a nonce-based CSP.

## deep (8 rules)

### <a id="smg-boot-001"></a>`SMG-BOOT-001` — The local verification sandbox could not reach the target application health endpoint within the boot timeout.
- **Severity:** `INFO` | **Layer:** `deep`
- **Remediation:** Ensure local dependencies and startup command succeed cleanly before running `--verify`.

### <a id="smg-deep-001"></a>`SMG-DEEP-001` — Live financial/mutation route accepts negative/NaN/Infinity/scientific-notation numeric payloads.
- **Severity:** `HIGH` | **Layer:** `deep`
- **Remediation:** Validate finite positive numeric bounds and enforce idempotency keys/row locks on financial mutations.

### <a id="smg-deep-002"></a>`SMG-DEEP-002` — Live concurrent replay (10x parallel identical requests) triggers double-spend / duplicate creation.
- **Severity:** `HIGH` | **Layer:** `deep`
- **Remediation:** Validate finite positive numeric bounds and enforce idempotency keys/row locks on financial mutations.

### <a id="smg-fuzz-crash"></a>`SMG-FUZZ-CRASH` — Adversarial sandbox payload caused HTTP 5xx server error or uncaught runtime exception.
- **Severity:** `CRITICAL` | **Layer:** `deep`
- **Remediation:** Validate all inputs defensively at boundaries and return structured 4xx client errors instead of panicking/500.

### <a id="smg-fuzz-encoding"></a>`SMG-FUZZ-ENCODING` — NUL byte or malformed UTF-8 input caused crash or unguarded parser failure during active sandbox verification.
- **Severity:** `HIGH` | **Layer:** `deep`
- **Remediation:** Sanitize/reject NUL bytes and invalid UTF-8 sequences cleanly with 4xx errors.

### <a id="smg-fuzz-schema"></a>`SMG-FUZZ-SCHEMA` — POST/PUT/PATCH financial route parameter (`amount`, `price`, `quantity`) omits strictly positive schema validation.
- **Severity:** `HIGH` | **Layer:** `deep`
- **Remediation:** Validate numeric bounds (`> 0`, finite) with Zod/Joi/Pydantic schemas before DB/balance writes.

### <a id="smg-fuzz-tamper"></a>`SMG-FUZZ-TAMPER` — HTTP request with negative or malformed numeric amount was accepted (`2xx`) inside isolated sandbox replay.
- **Severity:** `HIGH` | **Layer:** `deep`
- **Remediation:** Reject negative, zero, NaN, and non-finite payment/quantity values with HTTP 400/422.

### <a id="smg-sandbox-unbootable"></a>`SMG-SANDBOX-UNBOOTABLE` — Dynamic sandbox harness failed to start or connect to local target server; findings fall back to static/AST proof status.
- **Severity:** `INFO` | **Layer:** `deep`
- **Remediation:** Configure `[sandbox]` build/start command and health endpoint if active `--verify` replay is desired.

## deps (9 rules)

### <a id="smg-dep-001"></a>`SMG-DEP-001` — Package manifest or lockfile (`npm`, `Cargo`, `Go`, `PyPI`) resolves a version matched against offline/OSV CVE ranges, uses `*`/`latest`, or pulls over plain `http://`.
- **Severity:** `HIGH` | **Layer:** `deps`
- **Remediation:** Upgrade to the fixed version reported in advisory details and sync advisories via `smg deps sync`.

### <a id="smg-dep-proven"></a>`SMG-DEP-PROVEN` — A dependency with a known CVE is not only present in the lockfile, its vulnerable API symbol is actively imported and invoked from reachable application code.
- **Severity:** `CRITICAL` | **Layer:** `deps`
- **Remediation:** Upgrade the affected dependency immediately to the fixed version and re-run lockfile verification.

### <a id="smg-dep-safeapi"></a>`SMG-DEP-SAFEAPI` — A known CVE exists in an installed dependency version, though static reachability analysis did not observe direct calls to the affected symbol (OpenVEX `not_affected` candidate).
- **Severity:** `LOW` | **Layer:** `deps`
- **Remediation:** Upgrade the dependency when feasible and verify indirect/runtime invocation paths.

### <a id="smg-deps-001"></a>`SMG-DEPS-001` — Wildcard or mutable `#main` dependency specifiers pull unreviewed upstream code on every install.
- **Severity:** `MEDIUM` | **Layer:** `deps`
- **Remediation:** Pin dependencies to exact semver versions or immutable commit SHAs.

### <a id="smg-deps-002"></a>`SMG-DEPS-002` — Referencing `@internal/*` or `@corp/*` packages without a scoped registry pin risks public registry hijacking.
- **Severity:** `HIGH` | **Layer:** `deps`
- **Remediation:** Pin private scopes to your internal registry in `.npmrc` and claim the scope publicly.

### <a id="smg-deps-003"></a>`SMG-DEPS-003` — Plaintext HTTP package registries or disabled TLS verification allow MITM dependency tampering.
- **Severity:** `HIGH` | **Layer:** `deps`
- **Remediation:** Use HTTPS registries exclusively and keep TLS certificate verification enabled.

### <a id="smg-deps-004"></a>`SMG-DEPS-004` — Disabling lockfiles (`package-lock=false` / `--no-frozen-lockfile`) bypasses cryptographic integrity hashes.
- **Severity:** `MEDIUM` | **Layer:** `deps`
- **Remediation:** Commit lockfiles and install with `--frozen-lockfile` / `npm ci` / `cargo build --locked`.

### <a id="smg-deps-005"></a>`SMG-DEPS-005` — Dependency lifecycle script (preinstall/postinstall) executes curl/wget/powershell/base64 decode.
- **Severity:** `CRITICAL` | **Layer:** `deps`
- **Remediation:** Audit and remove remote fetch/exec commands from npm lifecycle scripts; run `npm ci --ignore-scripts` in CI.

### <a id="smg-deps-006"></a>`SMG-DEPS-006` — `preinstall`/`postinstall` scripts running `curl ... | sh` or `base64 -d | bash` are a primary supply-chain malware vector.
- **Severity:** `CRITICAL` | **Layer:** `deps`
- **Remediation:** Remove remote pipe-to-shell install hooks and run package managers with `--ignore-scripts`.

## dos (14 rules)

### <a id="smg-dos-001"></a>`SMG-DOS-001` — Regular expression contains nested repetition quantifiers (`(a+)+`, `(.*)*`, `([a-z]+)+`) susceptible to exponential CPU exhaustion on crafted inputs.
- **Severity:** `HIGH` | **Layer:** `dos`
- **Remediation:** Flatten nested quantifiers into linear non-ambiguous character classes and bound input string length before regex evaluation.

### <a id="smg-dos-002"></a>`SMG-DOS-002` — User-controlled regex pattern compiled directly (RegExp(req.query.q) / re.compile(input)).
- **Severity:** `HIGH` | **Layer:** `dos`
- **Remediation:** Enforce strict upper bounds, timeouts, rate limits, and eviction caps on untrusted allocations and loops.

### <a id="smg-dos-003"></a>`SMG-DOS-003` — HTTP server/client missing read/write/idle timeouts (Slowloris / connection exhaustion).
- **Severity:** `MEDIUM` | **Layer:** `dos`
- **Remediation:** Enforce strict upper bounds, timeouts, rate limits, and eviction caps on untrusted allocations and loops.

### <a id="smg-dos-004"></a>`SMG-DOS-004` — HTTP request body read into memory (io.ReadAll / req.body) without max body size limit.
- **Severity:** `MEDIUM` | **Layer:** `dos`
- **Remediation:** Wrap `r.Body` with `http.MaxBytesReader(w, r.Body, maxBytes)` before calling `io.ReadAll`.

### <a id="smg-dos-005"></a>`SMG-DOS-005` — Unbounded pagination limit (LIMIT req.query.limit) without max page cap (DB OOM).
- **Severity:** `MEDIUM` | **Layer:** `dos`
- **Remediation:** Enforce strict upper bounds, timeouts, rate limits, and eviction caps on untrusted allocations and loops.

### <a id="smg-dos-006"></a>`SMG-DOS-006` — Recursive JSON/XML/GraphQL parser without max nesting depth limit (stack overflow).
- **Severity:** `MEDIUM` | **Layer:** `dos`
- **Remediation:** Configure `validationRules: [depthLimit(7)]` and query complexity budgets on GraphQL servers.

### <a id="smg-dos-007"></a>`SMG-DOS-007` — XML Billion Laughs entity expansion / DTD enabled on XML parser.
- **Severity:** `HIGH` | **Layer:** `dos`
- **Remediation:** Disable DTD processing and entity expansion (`resolve_entities=False`, `DtdProcessing.Prohibit`, `defusedxml`).

### <a id="smg-dos-008"></a>`SMG-DOS-008` — Unbounded in-memory cache/map/Vec growing per request without LRU/TTL eviction cap.
- **Severity:** `MEDIUM` | **Layer:** `dos`
- **Remediation:** Enforce strict upper bounds, timeouts, rate limits, and eviction caps on untrusted allocations and loops.

### <a id="smg-dos-009"></a>`SMG-DOS-009` — Unbounded goroutine/thread/tokio::spawn per request without semaphore/concurrency cap.
- **Severity:** `HIGH` | **Layer:** `dos`
- **Remediation:** Enforce strict upper bounds, timeouts, rate limits, and eviction caps on untrusted allocations and loops.

### <a id="smg-dos-010"></a>`SMG-DOS-010` — Expensive CPU/crypto endpoint (bcrypt/PDF/image resize/search) missing rate limiting.
- **Severity:** `MEDIUM` | **Layer:** `dos`
- **Remediation:** Enforce strict upper bounds, timeouts, rate limits, and eviction caps on untrusted allocations and loops.

### <a id="smg-dos-011"></a>`SMG-DOS-011` — YAML alias bomb (billion laughs in YAML anchors/aliases) on untrusted YAML input.
- **Severity:** `HIGH` | **Layer:** `dos`
- **Remediation:** Enforce strict upper bounds, timeouts, rate limits, and eviction caps on untrusted allocations and loops.

### <a id="smg-dos-012"></a>`SMG-DOS-012` — Multipart file upload without max file count and max file size limit.
- **Severity:** `MEDIUM` | **Layer:** `dos`
- **Remediation:** Configure strict `limits: { fileSize: ..., files: ... }` on `multer`.

### <a id="smg-dos-013"></a>`SMG-DOS-013` — Unchecked slice/allocation size from untrusted length prefix in binary protocol parser.
- **Severity:** `HIGH` | **Layer:** `dos`
- **Remediation:** Enforce strict upper bounds, timeouts, rate limits, and eviction caps on untrusted allocations and loops.

### <a id="smg-dos-014"></a>`SMG-DOS-014` — Algorithmic complexity O(n^2) loop or unbounded string split/replace on user input.
- **Severity:** `MEDIUM` | **Layer:** `dos`
- **Remediation:** Enforce explicit byte/character length caps on untrusted inputs before splitting, replacing, or iterating.

## engine (11 rules)

### <a id="smg-conc-deadlock"></a>`SMG-CONC-DEADLOCK` — Holding a `std::sync::MutexGuard` or `RwLock` guard across an `.await` suspension point can deadlock async executor worker threads.
- **Severity:** `CRITICAL` | **Layer:** `engine`
- **Remediation:** Drop synchronous lock guards in an inner scope before `.await` or switch to `tokio::sync::Mutex` when locking across awaits.

### <a id="smg-eng-001"></a>`SMG-ENG-001` — Synchronous mutex/lock held across .await or blocking I/O inside async executor (deadlock/starvation).
- **Severity:** `MEDIUM` | **Layer:** `engine`
- **Remediation:** Drop synchronous locks before .await, enforce global lock order, bound DB pools, close resources with defer, and cancel goroutines via ctx.Done().

### <a id="smg-eng-002"></a>`SMG-ENG-002` — ABBA lock-order inversion across two mutexes/rwlocks (classic deadlock).
- **Severity:** `MEDIUM` | **Layer:** `engine`
- **Remediation:** Drop synchronous locks before .await, enforce global lock order, bound DB pools, close resources with defer, and cancel goroutines via ctx.Done().

### <a id="smg-eng-003"></a>`SMG-ENG-003` — Unclosed file/socket/HTTP response body/DB transaction on error or early return (resource leak).
- **Severity:** `MEDIUM` | **Layer:** `engine`
- **Remediation:** Drop synchronous locks before .await, enforce global lock order, bound DB pools, close resources with defer, and cancel goroutines via ctx.Done().

### <a id="smg-eng-004"></a>`SMG-ENG-004` — Goroutine leak: channel send/receive without context.Done() cancellation path.
- **Severity:** `MEDIUM` | **Layer:** `engine`
- **Remediation:** Drop synchronous locks before .await, enforce global lock order, bound DB pools, close resources with defer, and cancel goroutines via ctx.Done().

### <a id="smg-eng-005"></a>`SMG-ENG-005` — Data race: concurrent map read/write without sync.Mutex or sync.Map.
- **Severity:** `MEDIUM` | **Layer:** `engine`
- **Remediation:** Drop synchronous locks before .await, enforce global lock order, bound DB pools, close resources with defer, and cancel goroutines via ctx.Done().

### <a id="smg-eng-006"></a>`SMG-ENG-006` — unwrap()/expect() on untrusted network/user input in server request handler (remote panic DoS).
- **Severity:** `HIGH` | **Layer:** `engine`
- **Remediation:** Replace `unwrap()`/`expect()` on untrusted network input with fallible `?` error propagation.

### <a id="smg-eng-007"></a>`SMG-ENG-007` — Unhandled Promise rejection or bare except:pass silently swallowing security/auth errors.
- **Severity:** `MEDIUM` | **Layer:** `engine`
- **Remediation:** Fail closed on authentication/verification errors and log/propagate exceptions explicitly.

### <a id="smg-eng-008"></a>`SMG-ENG-008` — DB connection pool missing max open/idle connections or max lifetime (connection exhaustion).
- **Severity:** `MEDIUM` | **Layer:** `engine`
- **Remediation:** Drop synchronous locks before .await, enforce global lock order, bound DB pools, close resources with defer, and cancel goroutines via ctx.Done().

### <a id="smg-eng-deadlock"></a>`SMG-ENG-DEADLOCK` — Two call chains acquire mutexes in opposite canonical order (`ABBA`), a synchronous mutex guard spans `.await`/sleep, `mem::forget` leaks a lock guard, or a manual lock misses an early-return unlock.
- **Severity:** `CRITICAL` | **Layer:** `engine`
- **Remediation:** Acquire multiple locks in canonical order (`std::scoped_lock`) and drop sync guards before `.await`.

### <a id="smg-eng-leak"></a>`SMG-ENG-LEAK` — Acquired OS/DB handle (`fopen`, `os.Open`, `db.Query`, `http.Get`, socket) returns early or exits without `close()`/`defer`/`finally`/RAII cleanup.
- **Severity:** `HIGH` | **Layer:** `engine`
- **Remediation:** Close handles on every exit branch using RAII, `defer`, `using`/`with`, or `try { ... } finally`.

## frontend (19 rules)

### <a id="smg-fe-001"></a>`SMG-FE-001` — Prototype pollution via recursive merge/extend/setPath without __proto__/constructor/prototype guard.
- **Severity:** `HIGH` | **Layer:** `frontend`
- **Remediation:** Reject `__proto__`, `constructor`, and `prototype` keys before assigning dynamic properties.

### <a id="smg-fe-002"></a>`SMG-FE-002` — window.addEventListener('message') processes event.data without strict event.origin allowlist.
- **Severity:** `HIGH` | **Layer:** `frontend`
- **Remediation:** Verify `event.origin === EXPECTED_ORIGIN` as the first check inside every `message` listener.

### <a id="smg-fe-003"></a>`SMG-FE-003` — window.postMessage(sensitiveData, '*') broadcasts secrets to wildcard origin.
- **Severity:** `HIGH` | **Layer:** `frontend`
- **Remediation:** Specify the exact trusted recipient origin (e.g. `https://app.example.com`) instead of `'*'`.

### <a id="smg-fe-004"></a>`SMG-FE-004` — Electron BrowserWindow disables contextIsolation or enables nodeIntegration / webSecurity:false.
- **Severity:** `HIGH` | **Layer:** `frontend`
- **Remediation:** Set `contextIsolation: true`, `sandbox: true`, `nodeIntegration: false`, and `webSecurity: true`.

### <a id="smg-fe-005"></a>`SMG-FE-005` — Electron shell.openExternal(url) called on unvalidated URL (RCE via file:// / smb://).
- **Severity:** `CRITICAL` | **Layer:** `frontend`
- **Remediation:** Validate URL schemes, enforce strict CSP/SRI/noopener, and never leak server secrets to client bundles.

### <a id="smg-fe-006"></a>`SMG-FE-006` — Next.js/React Server Actions missing auth/authorization check inside 'use server' function.
- **Severity:** `CRITICAL` | **Layer:** `frontend`
- **Remediation:** Verify authentication and ownership at the start of every `'use server'` action before DB mutations.

### <a id="smg-fe-007"></a>`SMG-FE-007` — Next.js Server Component passes sensitive server object/secrets as props to Client Component.
- **Severity:** `CRITICAL` | **Layer:** `frontend`
- **Remediation:** Validate URL schemes, enforce strict CSP/SRI/noopener, and never leak server secrets to client bundles.

### <a id="smg-fe-008"></a>`SMG-FE-008` — Frontend stores long-lived auth JWT/refresh token in localStorage/sessionStorage (XSS theft).
- **Severity:** `MEDIUM` | **Layer:** `frontend`
- **Remediation:** Store session tokens in `HttpOnly; Secure; SameSite=Lax` cookies instead of Web Storage.

### <a id="smg-fe-009"></a>`SMG-FE-009` — External <script> or <link> CDN resource loaded without Subresource Integrity (integrity=sha384-...).
- **Severity:** `MEDIUM` | **Layer:** `frontend`
- **Remediation:** Validate URL schemes, enforce strict CSP/SRI/noopener, and never leak server secrets to client bundles.

### <a id="smg-fe-010"></a>`SMG-FE-010` — Tabnabbing: window.open(..., '_blank') or target='_blank' without noopener,noreferrer.
- **Severity:** `MEDIUM` | **Layer:** `frontend`
- **Remediation:** Validate URL schemes, enforce strict CSP/SRI/noopener, and never leak server secrets to client bundles.

### <a id="smg-fe-011"></a>`SMG-FE-011` — Shipping public `.map` files in production exposes original unminified source code, internal routes, and comments.
- **Severity:** `MEDIUM` | **Layer:** `frontend`
- **Remediation:** Disable public production source maps and upload maps privately to your error tracker.

### <a id="smg-fe-012"></a>`SMG-FE-012` — CSP header contains unsafe-inline or unsafe-eval or wildcard https: in script-src.
- **Severity:** `MEDIUM` | **Layer:** `frontend`
- **Remediation:** Validate URL schemes, enforce strict CSP/SRI/noopener, and never leak server secrets to client bundles.

### <a id="smg-fe-013"></a>`SMG-FE-013` — Service Worker caches authenticated/private API responses across user sessions.
- **Severity:** `HIGH` | **Layer:** `frontend`
- **Remediation:** Validate URL schemes, enforce strict CSP/SRI/noopener, and never leak server secrets to client bundles.

### <a id="smg-fe-014"></a>`SMG-FE-014` — Browser extension manifest requests broad <all_urls> host_permissions or eval in content script.
- **Severity:** `HIGH` | **Layer:** `frontend`
- **Remediation:** Validate URL schemes, enforce strict CSP/SRI/noopener, and never leak server secrets to client bundles.

### <a id="smg-fe-404"></a>`SMG-FE-404` — Frontend API call targets a backend route path not matched by discovered HTTP routers.
- **Severity:** `MEDIUM` | **Layer:** `frontend`
- **Remediation:** Align frontend request paths with mounted backend routes.

### <a id="smg-fe-err"></a>`SMG-FE-ERR` — Unhandled `.catch(() => {})` or missing error branch leaves UI actions failing silently or in broken state.
- **Severity:** `MEDIUM` | **Layer:** `frontend`
- **Remediation:** Propagate errors cleanly to UI state and avoid empty `.catch(() => {})` handlers.

### <a id="smg-fe-msg"></a>`SMG-FE-MSG` — Message event listener reads `event.data` without validating `event.origin`, sends messages with wildcard `"*"` targetOrigin, or mutates `document.domain`.
- **Severity:** `HIGH` | **Layer:** `frontend`
- **Remediation:** Enforce exact `event.origin` allowlists in `message` handlers and pass explicit origins to `postMessage()`.

### <a id="smg-fe-storage"></a>`SMG-FE-STORAGE` — Sensitive JWT, session, or API token persisted in Web Storage accessible to any XSS script.
- **Severity:** `MEDIUM` | **Layer:** `frontend`
- **Remediation:** Store session credentials in `HttpOnly; Secure; SameSite=Lax` cookies instead of Web Storage.

### <a id="smg-fe-tabnab"></a>`SMG-FE-TABNAB` — Legacy cross-origin opener link permits `window.opener` navigation tampering if `noopener` is omitted.
- **Severity:** `LOW` | **Layer:** `frontend`
- **Remediation:** Add `rel="noopener noreferrer"` to external links opened with `target="_blank"`.

## hw (15 rules)

### <a id="smg-hw-001"></a>`SMG-HW-001` — Firmware MMIO register write lacks address range/alignment validation.
- **Severity:** `HIGH` | **Layer:** `hw`
- **Remediation:** Validate MMIO bounds/alignment, use constant-time crypto operations, and clean/invalidate D-Cache or place DMA buffers in MPU non-cacheable RAM.

### <a id="smg-hw-002"></a>`SMG-HW-002` — OTA/SecureBoot firmware image flashed without Ed25519/ECDSA signature + monotonic anti-rollback check.
- **Severity:** `CRITICAL` | **Layer:** `hw`
- **Remediation:** Verify Ed25519/ECDSA firmware signatures and monotonic anti-rollback counters before flashing OTA images.

### <a id="smg-hw-003"></a>`SMG-HW-003` — DMA buffer shared with peripheral missing volatile/cache clean-invalidate barrier.
- **Severity:** `HIGH` | **Layer:** `hw`
- **Remediation:** Validate MMIO bounds/alignment, use constant-time crypto operations, and clean/invalidate D-Cache or place DMA buffers in MPU non-cacheable RAM.

### <a id="smg-hw-004"></a>`SMG-HW-004` — Secret-dependent branch or lookup table in embedded crypto (cache/power timing side-channel).
- **Severity:** `HIGH` | **Layer:** `hw`
- **Remediation:** Validate MMIO bounds/alignment, use constant-time crypto operations, and clean/invalidate D-Cache or place DMA buffers in MPU non-cacheable RAM.

### <a id="smg-hw-boot"></a>`SMG-HW-BOOT` — Bootloader or OTA firmware update writes flash or jumps to image without dominating signature validation and monotonic eFuse version checks.
- **Severity:** `CRITICAL` | **Layer:** `hw`
- **Remediation:** Enforce dominating cryptographic signature verification AND monotonic version fuse checks prior to flashing/booting.

### <a id="smg-hw-bounds"></a>`SMG-HW-BOUNDS` — Signed length values passed into `memcpy`/`copy_from_user` wrap into huge unsigned counts on negative values, or `offset + len` bypasses capacity checks.
- **Severity:** `CRITICAL` | **Layer:** `hw`
- **Remediation:** Verify non-negative signed bounds and overflow-safe relational `off <= cap && len <= cap - off` checks before copying.

### <a id="smg-hw-ct"></a>`SMG-HW-CT` — Cryptographic signing/cipher routine branches on secret scalar bits or indexes lookup tables by secret bytes instead of constant-time masking.
- **Severity:** `MEDIUM` | **Layer:** `hw`
- **Remediation:** Eliminate secret branches and dynamic S-box indexing with bitwise constant-time selects.

### <a id="smg-hw-dma"></a>`SMG-HW-DMA` — Starting DMA TX without `SCB_CleanDCache`/`dma_sync_single_for_device` transmits stale SRAM contents, and reading DMA RX without `SCB_InvalidateDCache`/`dma_sync_single_for_cpu` reads stale cache lines.
- **Severity:** `HIGH` | **Layer:** `hw`
- **Remediation:** Clean D-Cache before DMA TX, invalidate D-Cache after DMA RX, or place DMA buffers in non-cacheable MPU/DTCM memory.

### <a id="smg-hw-irq"></a>`SMG-HW-IRQ` — Task code acquires an ISR-shared lock without disabling interrupts (`spin_lock_irqsave`), or two driver routines acquire lock pairs in opposite orders.
- **Severity:** `CRITICAL` | **Layer:** `hw`
- **Remediation:** Use `spin_lock_irqsave` / `critical_section::with` for ISR-shared locks and enforce one strict lock hierarchy.

### <a id="smg-hw-linker"></a>`SMG-HW-LINKER` — GNU `.ld`/`.lds` `MEMORY` block grants simultaneous read, write, and execute (`rwx`) permissions to an SRAM/Flash region without negation, allowing DMA or stack/heap corruption to execute shellcode in place.
- **Severity:** `HIGH` | **Layer:** `hw`
- **Remediation:** Enforce W^X separation in linker scripts and MPU configuration: mark SRAM `rw` (non-executable) and Flash `rx` (read-only).

### <a id="smg-hw-mmio"></a>`SMG-HW-MMIO` — Hardware register access writes to non-writable linker regions (FLASH) or indexes an MMIO peripheral without CMSIS-SVD bounds validation or bitwise mask.
- **Severity:** `HIGH` | **Layer:** `hw`
- **Remediation:** Validate MMIO bases against board SVD/linker memory maps and mask dynamic offsets inside peripheral bounds.

### <a id="smg-hw-secrets"></a>`SMG-HW-SECRETS` — Firmware embeds hardcoded unlock passwords or provisioning secret keys inside source constants.
- **Severity:** `CRITICAL` | **Layer:** `hw`
- **Remediation:** Store device-unique root secrets in hardware OTP/eFuse keystores and disable debug backdoors in release builds.

### <a id="smg-hw-stack"></a>`SMG-HW-STACK` — GNU `.ld` linker script defines overlapping memory regions or `_Min_Stack_Size` exceeding SRAM, or inter-procedural call-graph + ISR stack depth exceeds stack budget.
- **Severity:** `CRITICAL` | **Layer:** `hw`
- **Remediation:** Keep all linker MEMORY regions strictly disjoint, eliminate unbounded recursion, and bound worst-case task + ISR stack frames within SRAM.

### <a id="smg-hw-toctou"></a>`SMG-HW-TOCTOU` — Untrusted external DMA/__user memory is dereferenced once for bounds checking and fetched a second time during copy/allocation, enabling concurrent DMA mutation bypass.
- **Severity:** `HIGH` | **Layer:** `hw`
- **Remediation:** Snapshot untrusted DMA/__user structs into local register/stack copies via `copy_from_user` or `READ_ONCE` before validation.

### <a id="smg-hw-typestate"></a>`SMG-HW-TYPESTATE` — Embedded pointer typestate tracks freed buffers accessed/freed twice or cryptographic key arrays exiting stack scope without `explicit_bzero`/`zeroize`.
- **Severity:** `HIGH` | **Layer:** `hw`
- **Remediation:** Zero pointers after free and scrub stack/heap cryptographic buffers with `explicit_bzero`, `memset_s`, or `ZeroizeOnDrop`.

## idor (14 rules)

### <a id="smg-idor-001"></a>`SMG-IDOR-001` — Route takes a caller-supplied identifier (`:id`, `{id}`, `[id]`) and accesses DB records without scoping the query by caller identity (`user_id`, `owner_id`, `tenant_id`).
- **Severity:** `HIGH` | **Layer:** `idor`
- **Remediation:** Scope database reads and updates using the server-verified caller identity (`req.user.id` / `current_user.id`) rather than request parameters alone.

### <a id="smg-idor-002"></a>`SMG-IDOR-002` — Bulk update/delete endpoint takes array of IDs without per-item ownership verification.
- **Severity:** `HIGH` | **Layer:** `idor`
- **Remediation:** Scope bulk queries with `where: { id: { in: ids }, ownerId: req.user.id }`.

### <a id="smg-idor-003"></a>`SMG-IDOR-003` — File download/presigned URL endpoint serves object key from user input without ACL check.
- **Severity:** `HIGH` | **Layer:** `idor`
- **Remediation:** Derive actor identity strictly from authenticated session state and verify resource ownership on every query.

### <a id="smg-idor-004"></a>`SMG-IDOR-004` — GraphQL resolver fetches node by global ID without checking ctx.user ownership.
- **Severity:** `HIGH` | **Layer:** `idor`
- **Remediation:** Authorize every GraphQL object/node lookup against `ctx.user.id` and tenant scope.

### <a id="smg-idor-005"></a>`SMG-IDOR-005` — Multi-tenant API accepts tenant_id from request body/query instead of authenticated JWT claim.
- **Severity:** `CRITICAL` | **Layer:** `idor`
- **Remediation:** Derive `tenant_id` strictly from the verified server-side session or JWT claim, never from client input.

### <a id="smg-idor-006"></a>`SMG-IDOR-006` — Invoice/receipt/export endpoint serves sequential numeric ID without owner check.
- **Severity:** `HIGH` | **Layer:** `idor`
- **Remediation:** Enforce `owner_id == req.user.id` in the DB query and use opaque UUIDs for export handles.

### <a id="smg-idor-007"></a>`SMG-IDOR-007` — Nested resource route /orgs/:orgId/items/:itemId verifies orgId but not itemId belonging to orgId.
- **Severity:** `HIGH` | **Layer:** `idor`
- **Remediation:** Derive actor identity strictly from authenticated session state and verify resource ownership on every query.

### <a id="smg-idor-008"></a>`SMG-IDOR-008` — Webhook/callback update modifies order/payment by payload ID without HMAC signature check.
- **Severity:** `HIGH` | **Layer:** `idor`
- **Remediation:** Derive actor identity strictly from authenticated session state and verify resource ownership on every query.

### <a id="smg-idor-009"></a>`SMG-IDOR-009` — Admin impersonation / act-as endpoint lacks strict superadmin role check + audit log.
- **Severity:** `CRITICAL` | **Layer:** `idor`
- **Remediation:** Derive actor identity strictly from authenticated session state and verify resource ownership on every query.

### <a id="smg-idor-010"></a>`SMG-IDOR-010` — Password/email change endpoint takes userId from request body instead of session user.
- **Severity:** `CRITICAL` | **Layer:** `idor`
- **Remediation:** Derive actor identity strictly from authenticated session state and verify resource ownership on every query.

### <a id="smg-idor-011"></a>`SMG-IDOR-011` — WebSocket room/channel subscribe accepts arbitrary roomId without membership authorization.
- **Severity:** `HIGH` | **Layer:** `idor`
- **Remediation:** Verify the authenticated user is a member of `roomId` before calling `socket.join(roomId)`.

### <a id="smg-idor-012"></a>`SMG-IDOR-012` — Background job status/result endpoint exposes job output by predictable jobId without owner check.
- **Severity:** `HIGH` | **Layer:** `idor`
- **Remediation:** Derive actor identity strictly from authenticated session state and verify resource ownership on every query.

### <a id="smg-idor-013"></a>`SMG-IDOR-013` — ORM raw query or bypass_rls/service_role client used in user-facing request handler.
- **Severity:** `CRITICAL` | **Layer:** `idor`
- **Remediation:** Derive actor identity strictly from authenticated session state and verify resource ownership on every query.

### <a id="smg-idor-014"></a>`SMG-IDOR-014` — API key/token revocation or deletion endpoint lacks check that token belongs to caller.
- **Severity:** `HIGH` | **Layer:** `idor`
- **Remediation:** Constrain token revocation queries with `WHERE id = $1 AND user_id = $2`.

## k8s (19 rules)

### <a id="smg-k8s-001"></a>`SMG-K8S-001` — Workload manifest enables `privileged: true`, `allowPrivilegeEscalation: true`, `hostPID: true`, or mounts `/var/run/docker.sock` / `/` via `hostPath`.
- **Severity:** `CRITICAL` | **Layer:** `k8s`
- **Remediation:** Set `privileged: false`, `allowPrivilegeEscalation: false`, drop `ALL` capabilities, and avoid host socket/root mounts.

### <a id="smg-k8s-002"></a>`SMG-K8S-002` — RBAC role grants wildcard `*` verbs across `*` resources or `secrets`, enabling full cluster administrative compromise from any bound workload.
- **Severity:** `CRITICAL` | **Layer:** `k8s`
- **Remediation:** Restrict RBAC rules strictly to minimal resource types and non-destructive verbs.

### <a id="smg-k8s-003"></a>`SMG-K8S-003` — Mounting sensitive host directories into a container enables trivial host credential theft and container escape.
- **Severity:** `CRITICAL` | **Layer:** `k8s`
- **Remediation:** Remove sensitive `hostPath` mounts and use `emptyDir`, `ConfigMap`, or CSI volumes.

### <a id="smg-k8s-004"></a>`SMG-K8S-004` — Running Kubernetes containers as root widens container escape and host filesystem compromise risk.
- **Severity:** `HIGH` | **Layer:** `k8s`
- **Remediation:** Set `runAsNonRoot: true` and a non-zero `runAsUser`.

### <a id="smg-k8s-005"></a>`SMG-K8S-005` — Allowing privilege escalation permits setuid/setgid binaries or kernel capabilities to elevate process privileges.
- **Severity:** `HIGH` | **Layer:** `k8s`
- **Remediation:** Set `securityContext.allowPrivilegeEscalation: false` on every container.

### <a id="smg-k8s-006"></a>`SMG-K8S-006` — Granting `SYS_ADMIN`, `NET_RAW`, or `SYS_PTRACE` enables container escape, packet spoofing, or host process injection.
- **Severity:** `HIGH` | **Layer:** `k8s`
- **Remediation:** Drop all capabilities (`capabilities.drop: [ALL]`) and remove dangerous `add` entries.

### <a id="smg-k8s-008"></a>`SMG-K8S-008` — Kubernetes container omits CPU/memory limits (noisy neighbor / cluster OOM DoS).
- **Severity:** `MEDIUM` | **Layer:** `k8s`
- **Remediation:** Disable default ServiceAccount token automount and configure explicit CPU/memory resource limits.

### <a id="smg-k8s-009"></a>`SMG-K8S-009` — Kubernetes Pod mounts default ServiceAccount token (missing automountServiceAccountToken: false).
- **Severity:** `MEDIUM` | **Layer:** `k8s`
- **Remediation:** Disable default ServiceAccount token automount and configure explicit CPU/memory resource limits.

### <a id="smg-k8s-010"></a>`SMG-K8S-010` — Wildcard RBAC verbs/resources or cluster-wide secret reads allow complete cluster compromise.
- **Severity:** `CRITICAL` | **Layer:** `k8s`
- **Remediation:** Scope RBAC roles strictly to explicit least-privilege verbs and resource names.

### <a id="smg-k8s-011"></a>`SMG-K8S-011` — These RBAC verbs allow direct code execution inside other pods or arbitrary RBAC privilege escalation.
- **Severity:** `CRITICAL` | **Layer:** `k8s`
- **Remediation:** Remove `pods/exec`, `pods/attach`, `impersonate`, `escalate`, and `bind` from non-platform roles.

### <a id="smg-k8s-012"></a>`SMG-K8S-012` — Binding `cluster-admin` to the `default` ServiceAccount or `system:unauthenticated` hands full cluster control to any pod or caller.
- **Severity:** `CRITICAL` | **Layer:** `k8s`
- **Remediation:** Never bind `cluster-admin` to `default`, `system:unauthenticated`, or `system:anonymous`.

### <a id="smg-k8s-013"></a>`SMG-K8S-013` — Setting `seccompProfile: Unconfined` removes kernel syscall filtering and widens container escape surfaces.
- **Severity:** `MEDIUM` | **Layer:** `k8s`
- **Remediation:** Set `securityContext.seccompProfile.type: RuntimeDefault`.

### <a id="smg-k8s-014"></a>`SMG-K8S-014` — Mutable `:latest` image tags allow silent upstream image replacement and break reproducible deployments.
- **Severity:** `MEDIUM` | **Layer:** `k8s`
- **Remediation:** Pin container images to an explicit version tag and immutable `sha256:` digest.

### <a id="smg-k8s-015"></a>`SMG-K8S-015` — NGINX snippet annotations permit arbitrary directive/Lua injection that can steal Kubernetes service account tokens across namespaces.
- **Severity:** `CRITICAL` | **Layer:** `k8s`
- **Remediation:** Disable snippet annotations and migrate to typed Ingress or Gateway API configuration.

### <a id="smg-k8s-016"></a>`SMG-K8S-016` — Containers running as UID 0 root increase blast radius if an application or runtime vulnerability is exploited.
- **Severity:** `MEDIUM` | **Layer:** `k8s`
- **Remediation:** Add a non-root `USER` instruction (e.g., `USER nonroot` or `USER 65532:65532`).

### <a id="smg-k8s-017"></a>`SMG-K8S-017` — Secrets set via `ENV` or `ARG` persist permanently in container image layer metadata and `docker history`.
- **Severity:** `CRITICAL` | **Layer:** `k8s`
- **Remediation:** Use BuildKit `--mount=type=secret` for build-time secrets and runtime injection for app secrets.

### <a id="smg-k8s-018"></a>`SMG-K8S-018` — Using `FROM <image>:latest` introduces supply-chain drift and unverified upstream changes.
- **Severity:** `MEDIUM` | **Layer:** `k8s`
- **Remediation:** Pin Dockerfile `FROM` base images to a specific version tag and `@sha256:` digest.

### <a id="smg-k8s-019"></a>`SMG-K8S-019` — Running a Compose service with `privileged: true` grants full host device and kernel capabilities.
- **Severity:** `CRITICAL` | **Layer:** `k8s`
- **Remediation:** Remove `privileged: true` and drop all unnecessary Linux capabilities.

### <a id="smg-k8s-020"></a>`SMG-K8S-020` — Kubernetes Secret YAML encodes values in reversible base64, exposing credentials in Git history.
- **Severity:** `CRITICAL` | **Layer:** `k8s`
- **Remediation:** Use SealedSecrets, ExternalSecrets Operator, or SOPS instead of committing raw `kind: Secret` manifests.

## memory (16 rules)

### <a id="smg-eng-int"></a>`SMG-ENG-INT` — Unchecked arithmetic wraps integer byte sizes into undersized heap allocations in C/C++ or Rust `unsafe` blocks.
- **Severity:** `CRITICAL` | **Layer:** `memory`
- **Remediation:** Use checked integer arithmetic (`__builtin_mul_overflow`, `calloc`, `checked_mul`, `Layout::array`) before allocation.

### <a id="smg-mem-001"></a>`SMG-MEM-001` — Unsafe unbounded C string/buffer functions: strcpy, strcat, sprintf, gets, scanf('%s').
- **Severity:** `HIGH` | **Layer:** `memory`
- **Remediation:** Replace with bounded equivalents (`snprintf`, `strlcpy`/`strncpy` with null-termination, `fgets`).

### <a id="smg-mem-002"></a>`SMG-MEM-002` — Format string vulnerability: printf/fprintf/syslog(user_str) without literal format specifier.
- **Severity:** `CRITICAL` | **Layer:** `memory`
- **Remediation:** Use literal format strings, checked arithmetic, explicit bounds validation, and unwind guards across FFI.

### <a id="smg-mem-003"></a>`SMG-MEM-003` — Integer overflow in allocation size: malloc(n * sizeof(T)) or calloc bypass.
- **Severity:** `CRITICAL` | **Layer:** `memory`
- **Remediation:** Use literal format strings, checked arithmetic, explicit bounds validation, and unwind guards across FFI.

### <a id="smg-mem-004"></a>`SMG-MEM-004` — Use-After-Free or Double-Free: pointer dereferenced or freed twice without NULLing.
- **Severity:** `CRITICAL` | **Layer:** `memory`
- **Remediation:** Enforce strict null/alignment/bounds checks, zero-initialize buffers, and wrap interior-mutable state in safe synchronization primitives.

### <a id="smg-mem-005"></a>`SMG-MEM-005` — Stack buffer overflow via memcpy/alloca/VLA with unchecked user-controlled length.
- **Severity:** `CRITICAL` | **Layer:** `memory`
- **Remediation:** Use literal format strings, checked arithmetic, explicit bounds validation, and unwind guards across FFI.

### <a id="smg-mem-006"></a>`SMG-MEM-006` — Signed-to-unsigned integer truncation/sign-extension before bounds check or memcpy.
- **Severity:** `CRITICAL` | **Layer:** `memory`
- **Remediation:** Use literal format strings, checked arithmetic, explicit bounds validation, and unwind guards across FFI.

### <a id="smg-mem-007"></a>`SMG-MEM-007` — Rust unsafe mem::transmute / slice::from_raw_parts with unvalidated pointer alignment/len.
- **Severity:** `CRITICAL` | **Layer:** `memory`
- **Remediation:** Enforce strict null/alignment/bounds checks, zero-initialize buffers, and wrap interior-mutable state in safe synchronization primitives.

### <a id="smg-mem-008"></a>`SMG-MEM-008` — Rust unsafe String::from_utf8_unchecked on untrusted external/network bytes.
- **Severity:** `HIGH` | **Layer:** `memory`
- **Remediation:** Use literal format strings, checked arithmetic, explicit bounds validation, and unwind guards across FFI.

### <a id="smg-mem-009"></a>`SMG-MEM-009` — Rust unsafe Send/Sync impl on interior-mutable raw pointer type without synchronization.
- **Severity:** `HIGH` | **Layer:** `memory`
- **Remediation:** Enforce strict null/alignment/bounds checks, zero-initialize buffers, and wrap interior-mutable state in safe synchronization primitives.

### <a id="smg-mem-010"></a>`SMG-MEM-010` — Rust FFI extern 'C' callback panicking across FFI boundary (immediate UB).
- **Severity:** `HIGH` | **Layer:** `memory`
- **Remediation:** Use literal format strings, checked arithmetic, explicit bounds validation, and unwind guards across FFI.

### <a id="smg-mem-011"></a>`SMG-MEM-011` — Go unsafe.Pointer arithmetic or reflect.SliceHeader/StringHeader mutation.
- **Severity:** `HIGH` | **Layer:** `memory`
- **Remediation:** Enforce strict null/alignment/bounds checks, zero-initialize buffers, and wrap interior-mutable state in safe synchronization primitives.

### <a id="smg-mem-012"></a>`SMG-MEM-012` — Null pointer dereference on unchecked malloc/calloc/realloc return value.
- **Severity:** `MEDIUM` | **Layer:** `memory`
- **Remediation:** Enforce strict null/alignment/bounds checks, zero-initialize buffers, and wrap interior-mutable state in safe synchronization primitives.

### <a id="smg-mem-013"></a>`SMG-MEM-013` — Out-of-bounds read/write via unchecked negative array index from signed integer.
- **Severity:** `CRITICAL` | **Layer:** `memory`
- **Remediation:** Use literal format strings, checked arithmetic, explicit bounds validation, and unwind guards across FFI.

### <a id="smg-mem-014"></a>`SMG-MEM-014` — Uninitialized stack memory read or leaked over network/IPC struct padding.
- **Severity:** `HIGH` | **Layer:** `memory`
- **Remediation:** Enforce strict null/alignment/bounds checks, zero-initialize buffers, and wrap interior-mutable state in safe synchronization primitives.

### <a id="smg-mem-bounds"></a>`SMG-MEM-BOUNDS` — Unbounded C/C++ string copies (`gets`/`strcpy`/`sprintf`/`printf(var)`), unchecked `memcpy` length, `mem::uninitialized()`, or unguarded `get_unchecked`.
- **Severity:** `CRITICAL` | **Layer:** `memory`
- **Remediation:** Use bounded copies, explicit capacity validation, literal format specifiers, and checked indexing.

## mobile (18 rules)

### <a id="smg-mob-001"></a>`SMG-MOB-001` — Android WebView enables setJavaScriptEnabled(true) with addJavascriptInterface or file access.
- **Severity:** `HIGH` | **Layer:** `mobile`
- **Remediation:** Disable file URL access in WebView and restrict `addJavascriptInterface` to trusted HTTPS origins only.

### <a id="smg-mob-002"></a>`SMG-MOB-002` — Android Manifest android:exported='true' on Activity/Service/Receiver/ContentProvider without permission.
- **Severity:** `HIGH` | **Layer:** `mobile`
- **Remediation:** Set `android:exported="false"` or enforce a signature-level `android:permission`.

### <a id="smg-mob-003"></a>`SMG-MOB-003` — `usesCleartextTraffic="true"`, `allowBackup="true"`, or `debuggable="true"` weakens mobile transport and local data security.
- **Severity:** `MEDIUM` | **Layer:** `mobile`
- **Remediation:** Disable cleartext traffic, backup, and debuggable flags in release Android manifests.

### <a id="smg-mob-004"></a>`SMG-MOB-004` — Android implicit Intent or mutable PendingIntent hijacking (missing FLAG_IMMUTABLE).
- **Severity:** `HIGH` | **Layer:** `mobile`
- **Remediation:** Use Keychain/EncryptedSharedPreferences, FLAG_IMMUTABLE PendingIntents, validated deep links, and redact release logs.

### <a id="smg-mob-005"></a>`SMG-MOB-005` — Android WebView onReceivedSslError calls handler.proceed() (MITM bypass).
- **Severity:** `HIGH` | **Layer:** `mobile`
- **Remediation:** Call `handler.cancel()` in `onReceivedSslError` instead of `handler.proceed()`.

### <a id="smg-mob-006"></a>`SMG-MOB-006` — Android custom HostnameVerifier returns true or TrustManager accepts all certs.
- **Severity:** `HIGH` | **Layer:** `mobile`
- **Remediation:** Use the platform default `TrustManager` and `HttpsURLConnection.getDefaultHostnameVerifier()`.

### <a id="smg-mob-007"></a>`SMG-MOB-007` — Android sensitive token/password stored in plaintext SharedPreferences or external storage.
- **Severity:** `HIGH` | **Layer:** `mobile`
- **Remediation:** Use Keychain/EncryptedSharedPreferences, FLAG_IMMUTABLE PendingIntents, validated deep links, and redact release logs.

### <a id="smg-mob-008"></a>`SMG-MOB-008` — Android deep link / App Link URI parameters passed unvalidated into WebView or Intent.
- **Severity:** `HIGH` | **Layer:** `mobile`
- **Remediation:** Use Keychain/EncryptedSharedPreferences, FLAG_IMMUTABLE PendingIntents, validated deep links, and redact release logs.

### <a id="smg-mob-009"></a>`SMG-MOB-009` — Setting `NSAllowsArbitraryLoads` to `<true/>` globally disables iOS TLS enforcement.
- **Severity:** `MEDIUM` | **Layer:** `mobile`
- **Remediation:** Remove `NSAllowsArbitraryLoads` or scope exceptions strictly to `NSExceptionDomains` over HTTPS.

### <a id="smg-mob-010"></a>`SMG-MOB-010` — iOS sensitive token stored in UserDefaults instead of Keychain.
- **Severity:** `HIGH` | **Layer:** `mobile`
- **Remediation:** Use Keychain/EncryptedSharedPreferences, FLAG_IMMUTABLE PendingIntents, validated deep links, and redact release logs.

### <a id="smg-mob-011"></a>`SMG-MOB-011` — iOS Keychain item uses kSecAttrAccessibleAlways instead of WhenUnlockedThisDeviceOnly.
- **Severity:** `MEDIUM` | **Layer:** `mobile`
- **Remediation:** Use Keychain/EncryptedSharedPreferences, FLAG_IMMUTABLE PendingIntents, validated deep links, and redact release logs.

### <a id="smg-mob-012"></a>`SMG-MOB-012` — iOS URLSession delegate bypasses SSL pinning / accepts invalid server trust.
- **Severity:** `HIGH` | **Layer:** `mobile`
- **Remediation:** Validate server trust via `SecTrustEvaluateWithError` and public-key pinning before accepting credentials.

### <a id="smg-mob-013"></a>`SMG-MOB-013` — Flutter WebView or HttpClient badCertificateCallback returns true unconditionally.
- **Severity:** `HIGH` | **Layer:** `mobile`
- **Remediation:** Remove `badCertificateCallback => true` and configure trusted certificates via `SecurityContext`.

### <a id="smg-mob-014"></a>`SMG-MOB-014` — Flutter/React Native stores JWT/secrets in SharedPreferences/AsyncStorage instead of SecureStorage.
- **Severity:** `HIGH` | **Layer:** `mobile`
- **Remediation:** Use Keychain/EncryptedSharedPreferences, FLAG_IMMUTABLE PendingIntents, validated deep links, and redact release logs.

### <a id="smg-mob-015"></a>`SMG-MOB-015` — Mobile app logs sensitive auth tokens/PII via Log.d / print / NSLog in release builds.
- **Severity:** `HIGH` | **Layer:** `mobile`
- **Remediation:** Use Keychain/EncryptedSharedPreferences, FLAG_IMMUTABLE PendingIntents, validated deep links, and redact release logs.

### <a id="smg-mob-ipc"></a>`SMG-MOB-IPC` — Android exports components without permissions, uses mutable PendingIntent + implicit Intent, exposes `addJavascriptInterface`/file URLs, or forwards unvalidated iOS deep-links to WebView.
- **Severity:** `HIGH` | **Layer:** `mobile`
- **Remediation:** Set `android:exported="false"`, use `FLAG_IMMUTABLE`, disable WebView file access, and allowlist deep-link hosts.

### <a id="smg-mob-storage"></a>`SMG-MOB-STORAGE` — Android/iOS/Flutter stores tokens, secrets, or PINs in unencrypted preferences, `allowBackup="true"`, `kSecAttrAccessibleAlways`, or unencrypted Hive/GetStorage boxes.
- **Severity:** `HIGH` | **Layer:** `mobile`
- **Remediation:** Use `EncryptedSharedPreferences`/Keychain/`FlutterSecureStorage` or encrypted Hive boxes with device-locked key protection.

### <a id="smg-mob-tls"></a>`SMG-MOB-TLS` — Mobile client/config enables cleartext traffic, empty `checkServerTrusted`, wildcard `HostnameVerifier`, `NSAllowsArbitraryLoads`, or `badCertificateCallback => true`.
- **Severity:** `CRITICAL` | **Layer:** `mobile`
- **Remediation:** Disable cleartext traffic in release builds, preserve default X509 validation, and pin server certificates.

## oauth (16 rules)

### <a id="smg-auth-pkce"></a>`SMG-AUTH-PKCE` — OAuth2 flows omitting PKCE `code_challenge`, CSRF `state` verification, or exact `redirect_uri` validation allow authorization code interception and account takeover.
- **Severity:** `HIGH` | **Layer:** `oauth`
- **Remediation:** Require PKCE (`S256`), bind unpredictable per-session `state`, and match `redirect_uri` against an exact pre-registered allowlist.

### <a id="smg-oauth-001"></a>`SMG-OAUTH-001` — Active verifier confirmed an OAuth2 authorization/callback endpoint accepted requests missing CSRF `state`, PKCE verification, or allowlisted `redirect_uri`.
- **Severity:** `HIGH` | **Layer:** `oauth`
- **Remediation:** Enforce per-request OAuth `state`, S256 PKCE, and exact pre-registered `redirect_uri` matching.

### <a id="smg-oauth-002"></a>`SMG-OAUTH-002` — OAuth2 public/SPA/mobile client omits PKCE (code_challenge / S256).
- **Severity:** `HIGH` | **Layer:** `oauth`
- **Remediation:** Require PKCE with `code_challenge_method=S256` for all public, SPA, and mobile OAuth2 clients.

### <a id="smg-oauth-003"></a>`SMG-OAUTH-003` — OAuth2 redirect_uri validated via substring/prefix/regex instead of exact allowlist match.
- **Severity:** `HIGH` | **Layer:** `oauth`
- **Remediation:** Compare `redirect_uri` using exact string equality against pre-registered callback URIs.

### <a id="smg-oauth-004"></a>`SMG-OAUTH-004` — OAuth2 implicit flow (response_type=token) exposes access token in URL fragment.
- **Severity:** `HIGH` | **Layer:** `oauth`
- **Remediation:** Verify SAML signatures, OIDC nonces, token audiences, refresh-token rotation, and allowlisted redirect URIs.

### <a id="smg-oauth-005"></a>`SMG-OAUTH-005` — OIDC ID token nonce claim not verified against session nonce (replay attack).
- **Severity:** `HIGH` | **Layer:** `oauth`
- **Remediation:** Verify SAML signatures, OIDC nonces, token audiences, refresh-token rotation, and allowlisted redirect URIs.

### <a id="smg-oauth-006"></a>`SMG-OAUTH-006` — OAuth2 social login auto-links account by unverified email (pre-account takeover).
- **Severity:** `CRITICAL` | **Layer:** `oauth`
- **Remediation:** Verify SAML signatures, OIDC nonces, token audiences, refresh-token rotation, and allowlisted redirect URIs.

### <a id="smg-oauth-007"></a>`SMG-OAUTH-007` — OAuth2 access_token or refresh_token logged or persisted in plaintext localStorage/cookies.
- **Severity:** `HIGH` | **Layer:** `oauth`
- **Remediation:** Never log OAuth2 access or refresh tokens; redact bearer credentials in structured logging.

### <a id="smg-oauth-008"></a>`SMG-OAUTH-008` — OAuth2 client_secret embedded in frontend/mobile bundle instead of confidential backend.
- **Severity:** `CRITICAL` | **Layer:** `oauth`
- **Remediation:** Remove `client_secret` from frontend/mobile clients and use OAuth2 Authorization Code + PKCE.

### <a id="smg-oauth-009"></a>`SMG-OAUTH-009` — OAuth2 token endpoint lacks audience/scope verification before granting privileged API access.
- **Severity:** `CRITICAL` | **Layer:** `oauth`
- **Remediation:** Verify SAML signatures, OIDC nonces, token audiences, refresh-token rotation, and allowlisted redirect URIs.

### <a id="smg-oauth-010"></a>`SMG-OAUTH-010` — OAuth2 refresh token reuse not detected or rotated (stolen refresh token persists).
- **Severity:** `HIGH` | **Layer:** `oauth`
- **Remediation:** Verify SAML signatures, OIDC nonces, token audiences, refresh-token rotation, and allowlisted redirect URIs.

### <a id="smg-oauth-011"></a>`SMG-OAUTH-011` — SAML XML signature wrapping (XSW) or unsigned assertion accepted in SSO handler.
- **Severity:** `CRITICAL` | **Layer:** `oauth`
- **Remediation:** Verify SAML signatures, OIDC nonces, token audiences, refresh-token rotation, and allowlisted redirect URIs.

### <a id="smg-oauth-012"></a>`SMG-OAUTH-012` — SAML RelayState redirect unvalidated (open redirect post-SSO).
- **Severity:** `HIGH` | **Layer:** `oauth`
- **Remediation:** Verify SAML signatures, OIDC nonces, token audiences, refresh-token rotation, and allowlisted redirect URIs.

### <a id="smg-oauth-013"></a>`SMG-OAUTH-013` — OIDC discovery /.well-known/openid-configuration fetched from user-supplied issuer (SSRF).
- **Severity:** `HIGH` | **Layer:** `oauth`
- **Remediation:** Verify SAML signatures, OIDC nonces, token audiences, refresh-token rotation, and allowlisted redirect URIs.

### <a id="smg-oauth-014"></a>`SMG-OAUTH-014` — OAuth2 authorization code not bound to single-use / client_id check on exchange.
- **Severity:** `HIGH` | **Layer:** `oauth`
- **Remediation:** Verify SAML signatures, OIDC nonces, token audiences, refresh-token rotation, and allowlisted redirect URIs.

### <a id="smg-oauth-015"></a>`SMG-OAUTH-015` — CORS wildcard enabled on OAuth token/userinfo endpoint allowing cross-origin token theft.
- **Severity:** `HIGH` | **Layer:** `oauth`
- **Remediation:** Restrict CORS on OAuth endpoints to explicitly registered client origins.

## path (10 rules)

### <a id="smg-path-001"></a>`SMG-PATH-001` — Tainted path segment reaches `fs.readFile`, `sendFile`, `os.Open`, or `open()` without `basename` or canonical prefix containment.
- **Severity:** `HIGH` | **Layer:** `path`
- **Remediation:** Canonicalize (`realpath`/`path.resolve`) and enforce a base-directory prefix check or `path.basename`.

### <a id="smg-path-002"></a>`SMG-PATH-002` — Prefix check bug: startsWith('/app/uploads') without trailing slash allows '/app/uploads_secret'.
- **Severity:** `HIGH` | **Layer:** `path`
- **Remediation:** Append `path.sep` (e.g. `baseDir + path.sep`) or use `path.relative()` after canonicalizing with `realpath`.

### <a id="smg-path-003"></a>`SMG-PATH-003` — Naive '../' string replace once (bypassed by '....//') instead of canonicalization.
- **Severity:** `HIGH` | **Layer:** `path`
- **Remediation:** Canonicalize paths with `realpath`/`canonicalize` and verify containment inside the base directory.

### <a id="smg-path-004"></a>`SMG-PATH-004` — Symlink traversal: file write/read follows attacker-created symlink outside sandbox directory.
- **Severity:** `HIGH` | **Layer:** `path`
- **Remediation:** Canonicalize paths against a fixed root directory, reject symlinks, and strip path separators from filenames.

### <a id="smg-path-005"></a>`SMG-PATH-005` — File upload uses original filename directly without sanitizing extension/basename (webroot RCE).
- **Severity:** `CRITICAL` | **Layer:** `path`
- **Remediation:** Canonicalize paths against a fixed root directory, reject symlinks, and strip path separators from filenames.

### <a id="smg-path-006"></a>`SMG-PATH-006` — File upload validates only client Content-Type header instead of magic bytes / extension allowlist.
- **Severity:** `HIGH` | **Layer:** `path`
- **Remediation:** Inspect file magic bytes server-side, enforce an extension allowlist, and store uploads outside webroot.

### <a id="smg-path-007"></a>`SMG-PATH-007` — Predictable temporary file in /tmp without O_EXCL/mkstemp (symlink race / temp file hijack).
- **Severity:** `HIGH` | **Layer:** `path`
- **Remediation:** Create temporary files using `mkstemp`/`tempfile.NamedTemporaryFile`/`os.CreateTemp` with `0600` mode.

### <a id="smg-path-008"></a>`SMG-PATH-008` — Static file server serves parent/dotfiles (.env, .git) without dotfiles:deny.
- **Severity:** `CRITICAL` | **Layer:** `path`
- **Remediation:** Set `dotfiles: 'deny'` on static file middleware and never serve the project root directory.

### <a id="smg-path-009"></a>`SMG-PATH-009` — URL-decoded or double-encoded %2e%2e%2f traversal in reverse proxy / custom router.
- **Severity:** `CRITICAL` | **Layer:** `path`
- **Remediation:** Canonicalize paths against a fixed root directory, reject symlinks, and strip path separators from filenames.

### <a id="smg-path-010"></a>`SMG-PATH-010` — Arbitrary file delete (unlink/rm -rf) on user-controlled path without root confinement.
- **Severity:** `HIGH` | **Layer:** `path`
- **Remediation:** Canonicalize paths against a fixed root directory, reject symlinks, and strip path separators from filenames.

## pqc (23 rules)

### <a id="smg-elf-broken-crypto"></a>`SMG-ELF-BROKEN-CRYPTO` — Static symbol scan of an `.elf`/`.so` artifact detected references to broken cryptographic primitives (`EVP_md5`, `MD5_Init`, `EVP_sha1`, `DES_ecb_encrypt`, `RC4_set_key`).
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Migrate linked libraries and code away from MD5/SHA-1/DES/RC4 to SHA-256/SHA-3 and AES-256-GCM.

### <a id="smg-elf-quantum-vuln"></a>`SMG-ELF-QUANTUM-VULN` — ELF binary imports classical public-key crypto symbols (`RSA_generate_key`, `ECDSA_sign`, `DH_generate_key`) with no detected FIPS 203/204 PQC symbols.
- **Severity:** `MEDIUM` | **Layer:** `pqc`
- **Remediation:** Plan binary library upgrades to OpenSSL 3.5+ or liboqs supporting hybrid ML-KEM-768 and ML-DSA-65.

### <a id="smg-pqc-002"></a>`SMG-PQC-002` — Hybrid KEM/KDF drops classical or ML-KEM shared secret instead of domain-separated combiner.
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Combine both classical and ML-KEM shared secrets in a domain-separated KDF, use Level 3/5 root params, and emit telemetry on any PQ fallback.

### <a id="smg-pqc-003"></a>`SMG-PQC-003` — Weak PQC parameter set (ML-KEM-512 / ML-DSA-44) used for high-assurance root/CA keys.
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Combine both classical and ML-KEM shared secrets in a domain-separated KDF, use Level 3/5 root params, and emit telemetry on any PQ fallback.

### <a id="smg-pqc-004"></a>`SMG-PQC-004` — Silent downgrade from hybrid PQ TLS (X25519MLKEM768) to classical-only without telemetry.
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Combine both classical and ML-KEM shared secrets in a domain-separated KDF, use Level 3/5 root params, and emit telemetry on any PQ fallback.

### <a id="smg-pqc-downgrade"></a>`SMG-PQC-DOWNGRADE` — Control flow falls back silently to classical key exchange/signatures if PQC/ML-KEM negotiation fails instead of rejecting per policy.
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Fail closed when required hybrid PQC handshakes are downgraded to classical-only suites.

### <a id="smg-pqc-grover"></a>`SMG-PQC-GROVER` — Symmetric 128-bit ciphers (`AES-128` -> `64` quantum bits) or 256-bit collision hashes fall below CNSA 2.0 128-bit post-quantum margins.
- **Severity:** `MEDIUM` | **Layer:** `pqc`
- **Remediation:** Upgrade symmetric encryption to `AES-256` / `ChaCha20-Poly1305` and hashes to `SHA-384`+.

### <a id="smg-pqc-hndl"></a>`SMG-PQC-HNDL` — Long-lived TLS/KMS/encryption channel uses Shor-vulnerable RSA/ECDH/X25519 asymmetric key exchange where (shelf_life + migration_time) - CRQC_horizon > 0.
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Upgrade long-lived key exchange to hybrid FIPS 203 `X25519MLKEM768` / `ML-KEM-768+` under `--compliance pqc`.

### <a id="smg-pqc-hybrid"></a>`SMG-PQC-HYBRID` — Hybrid key exchange invokes a KDF without concatenating both the classical ECDH/X25519 secret and the PQC KEM secret.
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Combine both `K_classic || K_pqc` plus ciphertext/public-key context inside a domain-separated KDF.

### <a id="smg-pqc-params"></a>`SMG-PQC-PARAMS` — PQC key generation uses NIST Category 1 parameter sets under Category 3+ policy or feeds deterministic/non-CSPRNG seeds into `ML-KEM`/`ML-DSA`.
- **Severity:** `CRITICAL` | **Layer:** `pqc`
- **Remediation:** Select `ML-KEM-768+` / `ML-DSA-65+` and supply cryptographic OS CSPRNG randomness (`OsRng`/`getrandom`).

### <a id="smg-pqc-shor"></a>`SMG-PQC-SHOR` — RSA, ECDSA, Ed25519, ECDH, or X25519 offers 0 effective post-quantum bits against polynomial-time Shor cryptanalysis.
- **Severity:** `MEDIUM` | **Layer:** `pqc`
- **Remediation:** Inventory affected keys via `--cbom` and plan staged migration to FIPS 204 `ML-DSA-65+` / FIPS 205 `SLH-DSA`.

### <a id="smg-tls-cert-expired"></a>`SMG-TLS-CERT-EXPIRED` — Active TLS X.509 validation proved that the server's leaf certificate `notAfter` timestamp has passed.
- **Severity:** `CRITICAL` | **Layer:** `pqc`
- **Remediation:** Renew and deploy a valid X.509 certificate immediately and automate rotation.

### <a id="smg-tls-cert-hostname"></a>`SMG-TLS-CERT-HOSTNAME` — Active TLS X.509 validation proved that the presented certificate's Subject Alternative Name (SAN) does not cover the requested hostname.
- **Severity:** `CRITICAL` | **Layer:** `pqc`
- **Remediation:** Reissue the TLS certificate with the exact target hostname in the X.509 Subject Alternative Name (SAN) extension.

### <a id="smg-tls-cert-invalid"></a>`SMG-TLS-CERT-INVALID` — Active TLS X.509 verification failed due to a malformed certificate, invalid signature, or broken chain.
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Regenerate and deploy a valid X.509v3 certificate and complete intermediate chain.

### <a id="smg-tls-cert-not-yet-valid"></a>`SMG-TLS-CERT-NOT-YET-VALID` — Active TLS X.509 validation proved that the server's leaf certificate `notBefore` timestamp is in the future.
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Synchronize host clocks via NTP and deploy a certificate valid for the current time window.

### <a id="smg-tls-cert-untrusted"></a>`SMG-TLS-CERT-UNTRUSTED` — Active TLS X.509 chain verification against the system trust store failed because the certificate is self-signed or signed by an untrusted CA.
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Install a valid certificate chain signed by a trusted CA and include all required intermediate certificates.

### <a id="smg-tls-hsts"></a>`SMG-TLS-HSTS` — HTTPS response lacks a strong `Strict-Transport-Security` header (`max-age >= 31536000`), leaving first-visit clients exposed to SSL-stripping downgrades.
- **Severity:** `MEDIUM` | **Layer:** `pqc`
- **Remediation:** Emit `Strict-Transport-Security: max-age=31536000; includeSubDomains` on all HTTPS responses.

### <a id="smg-tls-legacy"></a>`SMG-TLS-LEGACY` — Active STARTTLS/TLS audit completed a handshake using deprecated SSLv3, TLS 1.0, or TLS 1.1.
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Restrict STARTTLS and TLS listeners strictly to TLS 1.2 and TLS 1.3.

### <a id="smg-tls-pqc-ready"></a>`SMG-TLS-PQC-READY` — Active TLS handshake did not negotiate a NIST FIPS 203 hybrid post-quantum key-share group.
- **Severity:** `INFO` | **Layer:** `pqc`
- **Remediation:** Enable `X25519MLKEM768` in TLS 1.3 load balancers/reverse proxies (OpenSSL 3.5+, BoringSSL, Rustls).

### <a id="smg-tls-weak-cipher"></a>`SMG-TLS-WEAK-CIPHER` — Active TLS audit observed support for deprecated TLS versions or weak/export/CBC/RC4/3DES ciphers vulnerable to downgrade and padding-oracle attacks.
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Disable TLS 1.0/1.1 and non-AEAD ciphers; enforce TLS 1.3 with AEAD suites and hybrid ML-KEM key shares.

### <a id="smg-x509-expired"></a>`SMG-X509-EXPIRED` — Certificate validity window has already elapsed relative to the current UTC year, causing TLS validation failures or stale trust anchors.
- **Severity:** `HIGH` | **Layer:** `pqc`
- **Remediation:** Issue a fresh certificate and automate certificate rotation before expiration.

### <a id="smg-x509-no-san"></a>`SMG-X509-NO-SAN` — Modern TLS clients (RFC 6125 / Chrome / Go / Rustls) reject certificates that rely solely on Subject Common Name without a SAN (`2.5.29.17`) extension.
- **Severity:** `MEDIUM` | **Layer:** `pqc`
- **Remediation:** Re-issue the certificate with explicit DNS/IP Subject Alternative Name entries.

### <a id="smg-x509-weak-sig"></a>`SMG-X509-WEAK-SIG` — DER certificate embeds `md5WithRSAEncryption`, `sha1WithRSAEncryption`, or `ecdsa-with-SHA1`, which are vulnerable to practical chosen-prefix collision forgery.
- **Severity:** `CRITICAL` | **Layer:** `pqc`
- **Remediation:** Replace MD5/SHA-1 certificates immediately with SHA-256/SHA-384 ECDSA or FIPS 204 ML-DSA certificates.

## queue (10 rules)

### <a id="smg-queue-001"></a>`SMG-QUEUE-001` — Queue worker processes job payload directly into DB, payment, or command sinks without validating tenant ownership, schema types, or idempotency.
- **Severity:** `HIGH` | **Layer:** `queue`
- **Remediation:** Propagate verified tenant/user identity from producer to worker and validate job payloads & idempotency keys before execution.

### <a id="smg-queue-002"></a>`SMG-QUEUE-002` — Queue message deserialized with unsafe pickle/Java ObjectInputStream/polymorphic JSON.
- **Severity:** `CRITICAL` | **Layer:** `queue`
- **Remediation:** Validate queue payload schemas, avoid unsafe deserialization, configure DLQs, and commit offsets after processing.

### <a id="smg-queue-003"></a>`SMG-QUEUE-003` — Queue consumer lacks schema validation on untrusted message payload.
- **Severity:** `HIGH` | **Layer:** `queue`
- **Remediation:** Validate queue payload schemas, avoid unsafe deserialization, configure DLQs, and commit offsets after processing.

### <a id="smg-queue-004"></a>`SMG-QUEUE-004` — Queue consumer lacks idempotency check (at-least-once delivery causes duplicate billing/mutation).
- **Severity:** `HIGH` | **Layer:** `queue`
- **Remediation:** Persist and verify unique idempotency keys inside the same DB transaction before billing or state mutation.

### <a id="smg-queue-005"></a>`SMG-QUEUE-005` — Queue consumer missing dead-letter queue (DLQ) / max retry cap (poison-pill infinite loop).
- **Severity:** `MEDIUM` | **Layer:** `queue`
- **Remediation:** Validate queue payload schemas, avoid unsafe deserialization, configure DLQs, and commit offsets after processing.

### <a id="smg-queue-006"></a>`SMG-QUEUE-006` — Kafka/RabbitMQ/NATS/Redis broker connection without TLS or authentication credentials.
- **Severity:** `HIGH` | **Layer:** `queue`
- **Remediation:** Use TLS (`amqps://`/`rediss://`/`tls://`) with strong authentication credentials for non-loopback brokers.

### <a id="smg-queue-007"></a>`SMG-QUEUE-007` — Sensitive PII/secrets/tokens serialized in plaintext into Kafka/SQS/RabbitMQ messages.
- **Severity:** `HIGH` | **Layer:** `queue`
- **Remediation:** Validate queue payload schemas, avoid unsafe deserialization, configure DLQs, and commit offsets after processing.

### <a id="smg-queue-008"></a>`SMG-QUEUE-008` — Dynamic queue/topic/routing-key name constructed from user input without allowlist.
- **Severity:** `HIGH` | **Layer:** `queue`
- **Remediation:** Validate queue payload schemas, avoid unsafe deserialization, configure DLQs, and commit offsets after processing.

### <a id="smg-queue-009"></a>`SMG-QUEUE-009` — Batch message processor commits offset before processing completes (silent data loss).
- **Severity:** `MEDIUM` | **Layer:** `queue`
- **Remediation:** Validate queue payload schemas, avoid unsafe deserialization, configure DLQs, and commit offsets after processing.

### <a id="smg-queue-010"></a>`SMG-QUEUE-010` — Webhook/queue consumer trusts X-Webhook-Signature without constant-time HMAC verification.
- **Severity:** `CRITICAL` | **Layer:** `queue`
- **Remediation:** Verify webhook payloads using constant-time HMAC-SHA256 over the raw request body.

## race (7 rules)

### <a id="smg-race-001"></a>`SMG-RACE-001` — Financial or balance mutation can execute concurrently without an exclusive transaction boundary (`SELECT ... FOR UPDATE`, `$transaction`, `withTransaction`) or atomic idempotency key.
- **Severity:** `CRITICAL` | **Layer:** `race`
- **Remediation:** Wrap balance and payment mutations in a serializable/locking database transaction (`FOR UPDATE`) or atomic conditional update + idempotency key.

### <a id="smg-race-002"></a>`SMG-RACE-002` — Coupon/promo/voucher redemption lacks unique constraint or atomic conditional UPDATE.
- **Severity:** `HIGH` | **Layer:** `race`
- **Remediation:** Enforce a DB unique constraint on `(coupon_id, user_id)` or atomic `UPDATE ... WHERE used = false`.

### <a id="smg-race-003"></a>`SMG-RACE-003` — Payment/withdrawal/order endpoint missing idempotency key enforcement.
- **Severity:** `HIGH` | **Layer:** `race`
- **Remediation:** Pass a deterministic per-order `idempotencyKey` on every payment/transfer API call.

### <a id="smg-race-004"></a>`SMG-RACE-004` — Filesystem TOCTOU: access()/stat()/exists() followed by open()/write() on same path.
- **Severity:** `HIGH` | **Layer:** `race`
- **Remediation:** Use atomic file flags (`O_CREAT|O_EXCL`) and optimistic version locks or `CHECK >= 0` constraints.

### <a id="smg-race-005"></a>`SMG-RACE-005` — Rate-limiter uses non-atomic Redis GET + INCR instead of Lua script or MULTI/EXEC.
- **Severity:** `MEDIUM` | **Layer:** `race`
- **Remediation:** Use an atomic Redis Lua script (`EVAL`) or `INCR` + `EXPIRE` inside a `MULTI/EXEC` transaction.

### <a id="smg-race-006"></a>`SMG-RACE-006` — Inventory/seat reservation decrements stock without optimistic version lock or CHECK >= 0.
- **Severity:** `HIGH` | **Layer:** `race`
- **Remediation:** Use atomic file flags (`O_CREAT|O_EXCL`) and optimistic version locks or `CHECK >= 0` constraints.

### <a id="smg-race-007"></a>`SMG-RACE-007` — User registration/email verification race allows duplicate accounts or parallel invite abuse.
- **Severity:** `HIGH` | **Layer:** `race`
- **Remediation:** Enforce DB UNIQUE constraints with ON CONFLICT or serializable transactions around registration and invite redemption.

## secrets (30 rules)

### <a id="smg-sec-001"></a>`SMG-SEC-001` — Hardcoded live Stripe, PayPal, Razorpay, or webhook signing secrets allow unauthorized refunds, payouts, or forged webhook events.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke the live payment key immediately and inject it via a secrets manager.

### <a id="smg-sec-002"></a>`SMG-SEC-002` — Committed AWS `AKIA`/`ASIA`, GCP service account, or Azure client secrets grant direct cloud account takeover.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Rotate and revoke the cloud access key and migrate to short-lived OIDC / IAM roles.

### <a id="smg-sec-003"></a>`SMG-SEC-003` — Hardcoded AI provider API keys enable quota theft, billing abuse, and unauthorized access to fine-tuned models or files.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke the AI API key and load it strictly from environment variables or a secret vault.

### <a id="smg-sec-004"></a>`SMG-SEC-004` — Exposed GitHub (`ghp_`/`github_pat_`/`ghs_`) or GitLab (`glpat-`) tokens allow source code exfiltration and supply-chain injection.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke the Git token immediately and use short-lived CI OIDC tokens.

### <a id="smg-sec-005"></a>`SMG-SEC-005` — Committed bot or messaging tokens allow unauthorized message reading, impersonation, and SMS/voice billing abuse.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke the messaging/bot token and load it from a managed secret store.

### <a id="smg-sec-006"></a>`SMG-SEC-006` — Embedding non-placeholder credentials directly inside `postgres://`, `mysql://`, `mongodb+srv://`, or `redis://` URIs exposes production databases.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Remove embedded passwords from connection URIs and inject `DATABASE_URL` at runtime.

### <a id="smg-sec-007"></a>`SMG-SEC-007` — Committed RSA, EC, Ed25519, OpenSSH, PGP, or AGE private keys compromise TLS, SSH, signing, and data encryption.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke and rotate the exposed key, purge git history, and store keys in KMS/HSM.

### <a id="smg-sec-008"></a>`SMG-SEC-008` — Exposed registry publish tokens allow attackers to publish backdoored package versions to downstream users.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke the publish token immediately and switch to OIDC Trusted Publishers.

### <a id="smg-sec-009"></a>`SMG-SEC-009` — Exposed transactional email keys allow phishing from your verified domain and password-reset interception.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke the email API key and inject it via runtime environment secrets.

### <a id="smg-sec-010"></a>`SMG-SEC-010` — Variables prefixed with `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, or `NUXT_PUBLIC_` are inlined into client JavaScript bundles.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Remove the public client prefix and access secrets exclusively in server-side code.

### <a id="smg-sec-011"></a>`SMG-SEC-011` — Committing signing secret literals enables offline forgery of sessions, JWTs, and webhooks.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Load signing secrets from environment variables or a secret vault and rotate exposed keys.

### <a id="smg-sec-012"></a>`SMG-SEC-012` — Exposing platform admin or Supabase `service_role` keys bypasses Row-Level Security and grants full project control.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Rotate the admin/`service_role` key and restrict it to server-side secret storage.

### <a id="smg-sec-013"></a>`SMG-SEC-013` — Committed kubeconfig client keys or `.npmrc` `_authToken` values grant direct cluster or registry compromise.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Remove committed kubeconfig/.npmrc credentials, rotate them, and use env interpolation.

### <a id="smg-sec-014"></a>`SMG-SEC-014` — Hardcoded S3/R2/MinIO/B2 secret access keys allow unauthorized reading, exfiltration, or deletion of object buckets.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke the object storage secret key and use IAM roles or runtime secret injection.

### <a id="smg-sec-anthropic"></a>`SMG-SEC-ANTHROPIC` — Hardcoded Anthropic Claude API key detected in source or git commit history.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke the Anthropic key in the Anthropic Console and load it exclusively from runtime secret storage.

### <a id="smg-sec-apikey"></a>`SMG-SEC-APIKEY` — Source or config contains a matched provider credential (`OpenAI`, `Anthropic`, `Slack`, `GitLab`, `SendGrid`, `OpenRouter`, `HuggingFace`, etc.) passing entropy/placeholder verification.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke/rotate the exposed key immediately and load credentials exclusively from secret managers or runtime env vars.

### <a id="smg-sec-aws"></a>`SMG-SEC-AWS` — Hardcoded `AKIA`/`ASIA` AWS Access Key ID committed in source code or configuration.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Rotate IAM keys via AWS STS/IAM immediately and adopt short-lived OIDC/IAM roles.

### <a id="smg-sec-client-env"></a>`SMG-SEC-CLIENT-ENV` — Sensitive key name (`SECRET`, `PRIVATE_KEY`, `SERVICE_ROLE_KEY`, `DATABASE_URL`) is prefixed with `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, or `NUXT_PUBLIC_`, shipping it into client JavaScript bundles.
- **Severity:** `HIGH` | **Layer:** `secrets`
- **Remediation:** Rename private credentials without public bundler prefixes and access them strictly in server modules.

### <a id="smg-sec-custom"></a>`SMG-SEC-CUSTOM` — Secret literal matched a custom organization regex defined in `.gitleaks.toml` (`[[rules]]`).
- **Severity:** `HIGH` | **Layer:** `secrets`
- **Remediation:** Rotate the organization-specific token immediately and inject it via runtime secret storage.

### <a id="smg-sec-dburi"></a>`SMG-SEC-DBURI` — Connection string (`postgres://`, `mysql://`, `mongodb://`, `redis://`) embeds non-placeholder credentials.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Inject DB credentials from runtime secrets or IAM DB authentication outside source control.

### <a id="smg-sec-entropy"></a>`SMG-SEC-ENTROPY` — Umbrella secret hygiene category for high-entropy credentials, tokens, keys, and unignored secret files.
- **Severity:** `HIGH` | **Layer:** `secrets`
- **Remediation:** Move secrets into runtime secret managers, ignore `.env*` in `.gitignore`, and rotate exposed credentials.

### <a id="smg-sec-env"></a>`SMG-SEC-ENV` — Unencrypted `.env*` or private `.pem`/`.key` file is committed or missing matching `.gitignore` ignore rules.
- **Severity:** `HIGH` | **Layer:** `secrets`
- **Remediation:** Remove sensitive env/key files from git history, rotate values, and add ignore rules to `.gitignore`.

### <a id="smg-sec-gcp"></a>`SMG-SEC-GCP` — Hardcoded Google Cloud or Gemini `AIza...` API credential detected in git history or configuration.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Rotate and restrict the API key in Google Cloud Console (API + IP/referrer scopes) and load from secret env vars.

### <a id="smg-sec-github"></a>`SMG-SEC-GITHUB` — Hardcoded `ghp_`, `gho_`, `ghs_`, `ghr_`, `gph_`, or `github_pat_` token committed in source.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke the exposed GitHub token in GitHub Settings and use short-lived `GITHUB_TOKEN` or secret injection.

### <a id="smg-sec-google"></a>`SMG-SEC-GOOGLE` — Hardcoded Google API credential detected and targeted by opt-in live provider verification.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke or restrict the Google API key in Google Cloud Console and move it to secret environment configuration.

### <a id="smg-sec-jwt"></a>`SMG-SEC-JWT` — Literal three-segment JWT token (`eyJ...`) found hardcoded in non-test source/config.
- **Severity:** `HIGH` | **Layer:** `secrets`
- **Remediation:** Remove hardcoded JWT tokens and acquire tokens dynamically at runtime.

### <a id="smg-sec-key"></a>`SMG-SEC-KEY` — PKCS#1/PKCS#8/EC/OpenSSH/Age private key material or Azure AccountKey embedded in source or unencrypted `.pem` files.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke and re-issue affected keys/certificates and store private keys strictly outside version control.

### <a id="smg-sec-openai"></a>`SMG-SEC-OPENAI` — Hardcoded OpenAI project or user API key detected in source or git commit history.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke the exposed OpenAI key immediately and inject credentials via environment variables or a secret manager.

### <a id="smg-sec-slack"></a>`SMG-SEC-SLACK` — Hardcoded Slack token detected in source or git commit history.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Revoke the Slack token in Slack App Management and inject workspace tokens from encrypted secret storage.

### <a id="smg-sec-stripe"></a>`SMG-SEC-STRIPE` — Hardcoded live Stripe, Clerk, or Razorpay secret or webhook signing secret detected.
- **Severity:** `CRITICAL` | **Layer:** `secrets`
- **Remediation:** Roll payment keys immediately in provider dashboard and load exclusively from encrypted secret env vars.

## smuggle (11 rules)

### <a id="smg-http-smuggle"></a>`SMG-HTTP-SMUGGLE` — Interpolating unvalidated query/body parameters into `Set-Cookie`/`Location` headers enables response splitting, while using `Host`/`X-Forwarded-Host` in password-reset links enables token hijacking.
- **Severity:** `HIGH` | **Layer:** `smuggle`
- **Remediation:** Strip CR/LF from headers, restrict redirects to allowlisted relative/origin URLs, and build sensitive links strictly from a fixed `APP_URL`.

### <a id="smg-smuggle-001"></a>`SMG-SMUGGLE-001` — HTTP response header value contains unsanitized user input (CRLF injection / response splitting).
- **Severity:** `HIGH` | **Layer:** `smuggle`
- **Remediation:** Reject ambiguous CL/TE headers, strip CR/LF from headers/logs/SMTP fields, and preserve security headers.

### <a id="smg-smuggle-002"></a>`SMG-SMUGGLE-002` — HTTP parser accepts both Content-Length and Transfer-Encoding headers (CL.TE / TE.CL smuggling).
- **Severity:** `HIGH` | **Layer:** `smuggle`
- **Remediation:** Reject ambiguous CL/TE headers, strip CR/LF from headers/logs/SMTP fields, and preserve security headers.

### <a id="smg-smuggle-003"></a>`SMG-SMUGGLE-003` — Duplicate Content-Length headers with differing values not rejected with 400.
- **Severity:** `HIGH` | **Layer:** `smuggle`
- **Remediation:** Reject ambiguous CL/TE headers, strip CR/LF from headers/logs/SMTP fields, and preserve security headers.

### <a id="smg-smuggle-004"></a>`SMG-SMUGGLE-004` — HTTP/2 to HTTP/1.1 downgrade fails to reject CRLF/pseudo-header injection (H2.CL / H2.TE).
- **Severity:** `HIGH` | **Layer:** `smuggle`
- **Remediation:** Reject ambiguous CL/TE headers, strip CR/LF from headers/logs/SMTP fields, and preserve security headers.

### <a id="smg-smuggle-005"></a>`SMG-SMUGGLE-005` — Untrusted X-Forwarded-For / X-Real-IP trusted for IP allowlist or rate-limit bypass.
- **Severity:** `HIGH` | **Layer:** `smuggle`
- **Remediation:** Use the socket peer IP or configure trusted proxy hops before reading forwarded client IPs.

### <a id="smg-smuggle-006"></a>`SMG-SMUGGLE-006` — Cache poisoning via unkeyed X-Forwarded-Host / X-Original-URL / X-Rewrite-URL header.
- **Severity:** `HIGH` | **Layer:** `smuggle`
- **Remediation:** Build canonical/reset URLs from a static server-side `APP_ORIGIN` config instead of request headers.

### <a id="smg-smuggle-007"></a>`SMG-SMUGGLE-007` — Nginx proxy_pass trailing slash / merge_slashes off path traversal (off-by-slash).
- **Severity:** `HIGH` | **Layer:** `smuggle`
- **Remediation:** Keep `merge_slashes on` and match trailing slashes between `location /dir/` and `alias /path/dir/;`.

### <a id="smg-smuggle-008"></a>`SMG-SMUGGLE-008` — Nginx add_header in child location block silently drops parent security headers.
- **Severity:** `MEDIUM` | **Layer:** `smuggle`
- **Remediation:** Reject ambiguous CL/TE headers, strip CR/LF from headers/logs/SMTP fields, and preserve security headers.

### <a id="smg-smuggle-009"></a>`SMG-SMUGGLE-009` — SMTP/Email header injection via unsanitized CR/LF in To/Subject/From fields.
- **Severity:** `HIGH` | **Layer:** `smuggle`
- **Remediation:** Reject ambiguous CL/TE headers, strip CR/LF from headers/logs/SMTP fields, and preserve security headers.

### <a id="smg-smuggle-010"></a>`SMG-SMUGGLE-010` — Log injection / CRLF log forging writing raw user input into structured/audit logs.
- **Severity:** `MEDIUM` | **Layer:** `smuggle`
- **Remediation:** Reject ambiguous CL/TE headers, strip CR/LF from headers/logs/SMTP fields, and preserve security headers.

## sqli (20 rules)

### <a id="smg-sqli-001"></a>`SMG-SQLI-001` — Tainted HTTP/CLI input flows into string concatenation, template interpolation, or raw SQL execution (`query`, `raw`, `whereRaw`, `EXECUTE format`).
- **Severity:** `CRITICAL` | **Layer:** `sqli`
- **Remediation:** Use parameterized prepared queries (`$1`, `?`) or safe ORM query builders.

### <a id="smg-sqli-002"></a>`SMG-SQLI-002` — Interpolating variables via `${...}` inside `$queryRawUnsafe`, `knex.raw`, or `db.query` enables SQL injection.
- **Severity:** `CRITICAL` | **Layer:** `sqli`
- **Remediation:** Use parameterized bindings (`$1`, `?`, or Prisma tagged `$queryRaw`).

### <a id="smg-sqli-003"></a>`SMG-SQLI-003` — Formatting SQL strings with `fmt.Sprintf` bypasses driver parameterization and allows SQL injection.
- **Severity:** `HIGH` | **Layer:** `sqli`
- **Remediation:** Pass query arguments as separate parameters to `db.Query`/`db.Exec`/`gorm.Where`.

### <a id="smg-sqli-004"></a>`SMG-SQLI-004` — Java/Kotlin Statement.executeQuery or JPA createNativeQuery with string concatenation.
- **Severity:** `HIGH` | **Layer:** `sqli`
- **Remediation:** Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.

### <a id="smg-sqli-005"></a>`SMG-SQLI-005` — PHP mysqli_query / PDO::query / Laravel DB::raw with unparameterized variable interpolation.
- **Severity:** `CRITICAL` | **Layer:** `sqli`
- **Remediation:** Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.

### <a id="smg-sqli-006"></a>`SMG-SQLI-006` — C# SqlCommand / EF Core FromSqlRaw with interpolated/concatenated user input.
- **Severity:** `HIGH` | **Layer:** `sqli`
- **Remediation:** Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.

### <a id="smg-sqli-007"></a>`SMG-SQLI-007` — String interpolation (`#{...}`) inside ActiveRecord `where`/`order`/`find_by_sql` enables SQL injection.
- **Severity:** `HIGH` | **Layer:** `sqli`
- **Remediation:** Use hash conditions or `?` placeholder arrays in ActiveRecord queries.

### <a id="smg-sqli-008"></a>`SMG-SQLI-008` — Passing `format!()` strings into `sqlx::query` or `rusqlite` `execute` introduces SQL injection.
- **Severity:** `HIGH` | **Layer:** `sqli`
- **Remediation:** Use bound parameters (`.bind(...)` / `params![...]`) instead of `format!()`.

### <a id="smg-sqli-009"></a>`SMG-SQLI-009` — Dynamic ORDER BY / GROUP BY / column name from user input without strict allowlist.
- **Severity:** `HIGH` | **Layer:** `sqli`
- **Remediation:** Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.

### <a id="smg-sqli-010"></a>`SMG-SQLI-010` — MongoDB $where / $regex / raw req.body filter object enabling NoSQL operator injection ($ne/$gt).
- **Severity:** `CRITICAL` | **Layer:** `sqli`
- **Remediation:** Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.

### <a id="smg-sqli-011"></a>`SMG-SQLI-011` — LDAP filter/DN constructed via string concatenation without RFC 4515 escaping.
- **Severity:** `HIGH` | **Layer:** `sqli`
- **Remediation:** Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.

### <a id="smg-sqli-012"></a>`SMG-SQLI-012` — XPath / XQuery expression constructed with unsanitized user input.
- **Severity:** `HIGH` | **Layer:** `sqli`
- **Remediation:** Use parameterized bind placeholders or strict identifier/literal quoting (format %I/%L) instead of string concatenation.

### <a id="smg-sqli-013"></a>`SMG-SQLI-013` — ORM mass assignment: passing req.body directly into Model.create()/update() without allowlist.
- **Severity:** `HIGH` | **Layer:** `sqli`
- **Remediation:** Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.

### <a id="smg-sqli-014"></a>`SMG-SQLI-014` — PostgreSQL/MySQL stored procedure dynamic EXECUTE format() without %I/%L quoting.
- **Severity:** `HIGH` | **Layer:** `sqli`
- **Remediation:** Use parameterized bind placeholders or strict identifier/literal quoting (format %I/%L) instead of string concatenation.

### <a id="smg-sqli-015"></a>`SMG-SQLI-015` — Elasticsearch / OpenSearch raw JSON query or Painless script injection from user input.
- **Severity:** `CRITICAL` | **Layer:** `sqli`
- **Remediation:** Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.

### <a id="smg-sqli-016"></a>`SMG-SQLI-016` — Redis Lua EVAL/EVALSHA or raw RESP command built with untrusted input.
- **Severity:** `CRITICAL` | **Layer:** `sqli`
- **Remediation:** Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.

### <a id="smg-sqli-017"></a>`SMG-SQLI-017` — GraphQL-to-SQL dynamic filter/sort translator interpolating field names directly.
- **Severity:** `HIGH` | **Layer:** `sqli`
- **Remediation:** Use parameterized queries, allowlisted sort/filter columns, and strict schema validation for NoSQL/LDAP/Redis.

### <a id="smg-sqli-018"></a>`SMG-SQLI-018` — Second-order SQL injection: DB-loaded untrusted column interpolated into subsequent query.
- **Severity:** `HIGH` | **Layer:** `sqli`
- **Remediation:** Use parameterized bind placeholders or strict identifier/literal quoting (format %I/%L) instead of string concatenation.

### <a id="smg-sqli-mass"></a>`SMG-SQLI-MASS` — Raw request body flows directly into `.create(...)` / `.update(...)` without schema field allowlisting, allowing privilege fields like `role` or `isAdmin` to be overwritten.
- **Severity:** `HIGH` | **Layer:** `sqli`
- **Remediation:** Explicitly allowlist permitted fields or validate through a strict schema before persistence.

### <a id="smg-sqli-nosql"></a>`SMG-SQLI-NOSQL` — Unvalidated request object (`req.body`/`req.query`) flows directly into MongoDB `.find`/`.findOne` (`$ne`/`$gt`/`$where`) or Redis Lua `eval`.
- **Severity:** `CRITICAL` | **Layer:** `sqli`
- **Remediation:** Validate inputs with Zod/Joi/Pydantic and coerce fields explicitly to primitives or `$eq`.

## ssrf (17 rules)

### <a id="smg-redirect-001"></a>`SMG-REDIRECT-001` — Active HTTP probe observed a `3xx` `Location` redirect pointing to an attacker-supplied external domain.
- **Severity:** `HIGH` | **Layer:** `ssrf`
- **Remediation:** Validate redirect targets against an exact allowlist or strict local-path regex rejecting `//` and `\`.

### <a id="smg-ssrf-001"></a>`SMG-SSRF-001` — Untrusted URL or host reaches `fetch`, `axios`, `requests.get`, `http.Get`, or `reqwest::get` without hostname allowlisting or private-IP blocking.
- **Severity:** `HIGH` | **Layer:** `ssrf`
- **Remediation:** Enforce HTTPS scheme, explicit hostname allowlist, and block loopback/link-local/RFC1918 targets.

### <a id="smg-ssrf-002"></a>`SMG-SSRF-002` — SSRF guard missing IPv4-mapped IPv6 (::ffff:127.0.0.1), CGNAT (100.64/10), or ULA (fc00::/7) block.
- **Severity:** `HIGH` | **Layer:** `ssrf`
- **Remediation:** Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.

### <a id="smg-ssrf-003"></a>`SMG-SSRF-003` — SSRF guard vulnerable to DNS rebinding (resolves DNS twice instead of pinning resolved IP).
- **Severity:** `HIGH` | **Layer:** `ssrf`
- **Remediation:** Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.

### <a id="smg-ssrf-004"></a>`SMG-SSRF-004` — SSRF bypass via HTTP 301/302 redirect following to internal/private IP without re-validating target.
- **Severity:** `HIGH` | **Layer:** `ssrf`
- **Remediation:** Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.

### <a id="smg-ssrf-005"></a>`SMG-SSRF-005` — Cloud metadata endpoint (169.254.169.254 / fd00:ec2::254 / metadata.google.internal) reachable.
- **Severity:** `CRITICAL` | **Layer:** `ssrf`
- **Remediation:** Block link-local/metadata IPs in outbound HTTP clients and enforce IMDSv2.

### <a id="smg-ssrf-006"></a>`SMG-SSRF-006` — Headless browser (Puppeteer/Playwright/wkhtmltopdf/WeasyPrint) renders untrusted HTML/URL (SSRF + file://).
- **Severity:** `CRITICAL` | **Layer:** `ssrf`
- **Remediation:** Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.

### <a id="smg-ssrf-007"></a>`SMG-SSRF-007` — Webhook delivery URL not validated against private/loopback/link-local ranges.
- **Severity:** `HIGH` | **Layer:** `ssrf`
- **Remediation:** Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.

### <a id="smg-ssrf-008"></a>`SMG-SSRF-008` — URL parser confusion (user@evil.com / backslash / octal IP 0177.0.0.1 / decimal IP 2130706433).
- **Severity:** `HIGH` | **Layer:** `ssrf`
- **Remediation:** Resolve DNS, parse canonical IP addresses, and block all RFC1918/loopback/link-local/ULA ranges.

### <a id="smg-ssrf-009"></a>`SMG-SSRF-009` — Open redirect via unvalidated next/redirect/returnUrl query parameter.
- **Severity:** `HIGH` | **Layer:** `ssrf`
- **Remediation:** Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.

### <a id="smg-ssrf-010"></a>`SMG-SSRF-010` — Open redirect bypass via protocol-relative URL (//evil.com) or backslash (/\evil.com).
- **Severity:** `HIGH` | **Layer:** `ssrf`
- **Remediation:** Reject targets starting with `//` or `/\`, or parse against a fixed base origin and check exact `origin`.

### <a id="smg-ssrf-011"></a>`SMG-SSRF-011` — Non-HTTP schemes (file://, gopher://, dict://, ftp://) permitted in URL fetcher/curl.
- **Severity:** `HIGH` | **Layer:** `ssrf`
- **Remediation:** Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.

### <a id="smg-ssrf-012"></a>`SMG-SSRF-012` — SVG/XML/CSS external resource fetch (@import / xlink:href) in server-side renderer.
- **Severity:** `HIGH` | **Layer:** `ssrf`
- **Remediation:** Disable local file access and intercept/block non-allowlisted outbound requests in server-side renderers.

### <a id="smg-ssrf-013"></a>`SMG-SSRF-013` — Reverse proxy / API gateway dynamic upstream target constructed from request header/path.
- **Severity:** `CRITICAL` | **Layer:** `ssrf`
- **Remediation:** Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.

### <a id="smg-ssrf-014"></a>`SMG-SSRF-014` — Image/avatar/favicon proxy fetches arbitrary URL without size limit, timeout, or MIME check.
- **Severity:** `HIGH` | **Layer:** `ssrf`
- **Remediation:** Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.

### <a id="smg-ssrf-015"></a>`SMG-SSRF-015` — Database/JDBC/Redis connection string constructed from user-controlled host/port.
- **Severity:** `CRITICAL` | **Layer:** `ssrf`
- **Remediation:** Allowlist `https://` targets, pin resolved IPs against private/IPv6-mapped/CGNAT ranges, and disable unsafe redirects.

### <a id="smg-ssrf-redirect"></a>`SMG-SSRF-REDIRECT` — Untrusted parameter flows into `res.redirect` / `window.location.href` without relative-path or allowlist enforcement.
- **Severity:** `HIGH` | **Layer:** `ssrf`
- **Remediation:** Allow only verified relative paths (`/dashboard`) rejecting `//`, backslashes (`\`), and control characters, or use an explicit host allowlist.

## state (6 rules)

### <a id="smg-state-001"></a>`SMG-STATE-001` — Order shipping, payout release, or refund handlers set terminal states without verifying prerequisite states (`PAID`/`VERIFIED`), allowing free fulfillment or double payout attacks.
- **Severity:** `HIGH` | **Layer:** `state`
- **Remediation:** Validate allowed finite-state transitions in application logic AND enforce atomic compare-and-set `WHERE status = 'EXPECTED_PREV'` predicates in SQL.

### <a id="smg-state-002"></a>`SMG-STATE-002` — Checkout/fulfillment trusts client-submitted price, discount, tax, or total amount.
- **Severity:** `HIGH` | **Layer:** `state`
- **Remediation:** Recompute prices server-side, reject negative amounts, deduplicate webhook event IDs, and enforce workflow states.

### <a id="smg-state-003"></a>`SMG-STATE-003` — Negative quantity or amount accepted in cart/transfer/refund endpoint (reverse credit).
- **Severity:** `HIGH` | **Layer:** `state`
- **Remediation:** Recompute prices server-side, reject negative amounts, deduplicate webhook event IDs, and enforce workflow states.

### <a id="smg-state-004"></a>`SMG-STATE-004` — Floating-point (float/double/Number) used for financial currency math instead of integer cents/Decimal.
- **Severity:** `MEDIUM` | **Layer:** `state`
- **Remediation:** Use integer minor units (cents) or fixed-point Decimal arithmetic for all financial calculations.

### <a id="smg-state-005"></a>`SMG-STATE-005` — Multi-step onboarding/KYC/approval workflow skips required intermediate step via direct API call.
- **Severity:** `HIGH` | **Layer:** `state`
- **Remediation:** Recompute prices server-side, reject negative amounts, deduplicate webhook event IDs, and enforce workflow states.

### <a id="smg-state-007"></a>`SMG-STATE-007` — Webhook replay without event_id deduplication triggers duplicate fulfillment/payout.
- **Severity:** `HIGH` | **Layer:** `state`
- **Remediation:** Recompute prices server-side, reject negative amounts, deduplicate webhook event IDs, and enforce workflow states.

## web3 (29 rules)

### <a id="smg-move-ability-leak"></a>`SMG-MOVE-ABILITY-LEAK` — Adding `copy` to a Coin/Balance/Receipt/Cap struct allows infinite duplication, while adding `drop` to a FlashLoan hot-potato receipt allows skipping repayment.
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Remove `copy` from scarce asset/capability structs and remove `drop` from flash-loan receipts so callers must settle them.

### <a id="smg-move-entry-no-auth"></a>`SMG-MOVE-ENTRY-NO-AUTH` — Public Move entrypoint performing mint, burn, withdraw, pause, or upgrade actions omits a `&AdminCap`/`&OwnerCap` parameter and `tx_context::sender` check.
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Require a module-owned capability reference (`&AdminCap`) or explicit sender assertion on every privileged `public entry` function.

### <a id="smg-move-shared-cap"></a>`SMG-MOVE-SHARED-CAP` — Calling `transfer::share_object` or `public_share_object` on an `AdminCap`/`OwnerCap`/`TreasuryCap` exposes privileged authority to any transaction sender.
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Transfer capability objects strictly to a controlled owner address or multisig via `transfer::transfer`, never `share_object`.

### <a id="smg-sol-arbitrary-cpi"></a>`SMG-SOL-ARBITRARY-CPI` — Passing an untyped `AccountInfo` program account into `invoke`/`invoke_signed` without verifying its key against a hardcoded/Anchor `Program<'info, T>` allows arbitrary CPI spoofing.
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Type CPI target accounts as Anchor `Program<'info, ExpectedProgram>` or assert `program.key() == &expected_program::ID` before `invoke`.

### <a id="smg-sol-init-if-needed"></a>`SMG-SOL-INIT-IF-NEEDED` — Using `#[account(init_if_needed, ...)]` without checking whether the account was already initialized allows attackers to overwrite existing account ownership or state.
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Prefer separate `init` and update instructions, or explicitly verify an `is_initialized` discriminator flag before mutating.

### <a id="smg-sol-pda-noncanonical"></a>`SMG-SOL-PDA-NONCANONICAL` — Deriving PDAs with `create_program_address` and an unverified caller bump permits multiple valid bump seeds to create shadow PDAs bypassing uniqueness checks.
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Derive canonical bumps with `Pubkey::find_program_address` or Anchor `#[account(seeds = [...], bump)]` and persist the canonical bump.

### <a id="smg-web3-001"></a>`SMG-WEB3-001` — Reentrancy via external call (.call/.transfer/ERC777/ERC721 safeTransfer) before state update.
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Follow Checks-Effects-Interactions, restrict delegatecall targets, and bind signatures to chainId/contract/nonce.

### <a id="smg-web3-002"></a>`SMG-WEB3-002` — Unchecked low-level call return value or ERC20 transfer without SafeERC20.
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Capture `(bool ok, ) = target.call{...}(...); require(ok);` and use OpenZeppelin `SafeERC20` for tokens.

### <a id="smg-web3-003"></a>`SMG-WEB3-003` — tx.origin used for authorization instead of msg.sender (phishing attack).
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Replace `tx.origin` authorization checks with `msg.sender`.

### <a id="smg-web3-004"></a>`SMG-WEB3-004` — Cross-chain bridge / signature replay missing chainId, contract address, or nonce.
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Follow Checks-Effects-Interactions, restrict delegatecall targets, and bind signatures to chainId/contract/nonce.

### <a id="smg-web3-005"></a>`SMG-WEB3-005` — Uniswap/DEX swap executed with amountOutMin=0 or no deadline (sandwich/MEV drain).
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Enforce a non-zero caller/oracle-derived `amountOutMin` and strict `deadline` timestamp on all swaps.

### <a id="smg-web3-006"></a>`SMG-WEB3-006` — Solana Anchor missing signer/owner/has_one constraint or arbitrary CPI program ID.
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Use typed `Account<'info, T>`, `Signer<'info>`, `Program<'info, P>`, and explicit `has_one`/owner constraints.

### <a id="smg-web3-007"></a>`SMG-WEB3-007` — Sui/Aptos Move capability or coin struct missing authorization or granted unsafe copy/drop.
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Remove `copy` and `drop` from Move capabilities, coins, and flash-loan hot-potato receipts.

### <a id="smg-web3-008"></a>`SMG-WEB3-008` — Delegatecall to user-controlled target address or uninitialized proxy implementation.
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Follow Checks-Effects-Interactions, restrict delegatecall targets, and bind signatures to chainId/contract/nonce.

### <a id="smg-web3-access"></a>`SMG-WEB3-ACCESS` — Public/external admin, mint, sweep, upgrade, delegatecall, or upgradeable `initialize` entry lacks caller authorization (`onlyOwner`/`onlyRole`/`initializer`), or trusts `tx.origin`.
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Enforce `msg.sender` role modifiers / `initializer` guards on privileged entrypoints and forbid `tx.origin` or user-controlled `delegatecall` targets.

### <a id="smg-web3-diamond-clash"></a>`SMG-WEB3-DIAMOND-CLASH` — Two Diamond facets expose functions whose canonical ABI signatures hash to the same 4-byte Keccak-256 selector, causing silent selector shadowing or route hijacking.
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Ensure all Diamond facet external/public functions have distinct 4-byte selectors and reject duplicate selectors in `diamondCut`.

### <a id="smg-web3-erc4626-inflation"></a>`SMG-WEB3-ERC4626-INFLATION` — Vault computes share ratios directly from `totalAssets()` and `totalSupply()` without virtual shares/decimals offset or dead-share minting.
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Adopt OpenZeppelin ERC-4626 virtual offset (`_decimalsOffset()`) or mint dead shares to `address(0)` on initialization.

### <a id="smg-web3-flashloan-auth"></a>`SMG-WEB3-FLASHLOAN-AUTH` — External flash-loan callback executes privileged transfers or state updates without verifying `msg.sender == lendingPool` and `initiator == address(this)`.
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Verify both `msg.sender` equals the trusted pool contract AND `initiator == address(this)` inside every flash-loan callback.

### <a id="smg-web3-impl-selfdestruct"></a>`SMG-WEB3-IMPL-SELFDESTRUCT` — A `selfdestruct` or arbitrary `delegatecall` inside a proxy implementation can permanently brick all delegating proxies.
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Remove `selfdestruct` and arbitrary `delegatecall` entrypoints from upgradeable logic contracts.

### <a id="smg-web3-move"></a>`SMG-WEB3-MOVE` — Privileged Move entry exposes `public init` or executes admin/mint/withdraw/split logic without `&AdminCap` capability verification or positive coin bounds.
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Keep module `init` private (`fun init`), gate admin actions behind `&AdminCap`/`&OwnerCap`, and reject zero-value splits/flash receipts.

### <a id="smg-web3-oracle"></a>`SMG-WEB3-ORACLE` — Protocol relies directly on `getReserves()` spot ratio for collateral pricing or ignores Chainlink `latestRoundData()` staleness (`updatedAt`/`answeredInRound` and price > 0).
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Use TWAP / Chainlink feeds with strict positive price, `updatedAt` heartbeat, and `answeredInRound >= roundId` validation instead of single-block spot reserves.

### <a id="smg-web3-oracle-stale"></a>`SMG-WEB3-ORACLE-STALE` — Oracle consumer uses Chainlink `answer` without verifying `answer > 0`, `updatedAt` freshness within heartbeat, and `answeredInRound >= roundId`.
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Validate positive answer, `updatedAt` staleness threshold, `answeredInRound >= roundId`, and L2 sequencer uptime feed where applicable.

### <a id="smg-web3-reentrancy"></a>`SMG-WEB3-REENTRANCY` — External call / ETH transfer executes before accounting state updates (or stale reserves are exposed to read-only view functions) without a shared ReentrancyGuard mutex.
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Apply Checks-Effects-Interactions before external calls and guard both mutators and dependent view functions with ReentrancyGuard (`nonReentrant`).

### <a id="smg-web3-replay"></a>`SMG-WEB3-REPLAY` — Off-chain signature verification uses `ecrecover` without non-zero signer checks, nonce consumption, chainId/verifyingContract binding, or low-`s` malleability rejection.
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Use OpenZeppelin `ECDSA.recover`, bind EIP-712 `chainid` and `address(this)`, consume single-use nonces before external calls, and reject `address(0)`.

### <a id="smg-web3-rounding"></a>`SMG-WEB3-ROUNDING` — Vault share math or scaling divides before multiplying, allows 1-wei donation inflation to round shares to 0, or credits nominal transferFrom input instead of net received balance.
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Use virtual shares/offset or dead shares (`MINIMUM_LIQUIDITY`), multiply before dividing (`mulDiv`), and measure post-transfer balance deltas.

### <a id="smg-web3-solana"></a>`SMG-WEB3-SOLANA` — Instruction account reads `AccountInfo`/`UncheckedAccount` authority without `Signer<'info>`, owner check, canonical `find_program_address`, or validated `Program<'info, ...>` CPI target.
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Use typed Anchor `Signer<'info>`, `Account<'info, T>` with `has_one`/`constraint`, canonical `bump`, and `Program<'info, ...>` CPI wrappers.

### <a id="smg-web3-spot-oracle"></a>`SMG-WEB3-SPOT-ORACLE` — Contract computes asset price directly from `getReserves()` or `balanceOf()` ratios within a single transaction, enabling instant flash-loan price manipulation.
- **Severity:** `HIGH` | **Layer:** `web3`
- **Remediation:** Replace instantaneous AMM spot reserve ratios with time-weighted average prices (TWAP) or validated Chainlink feeds.

### <a id="smg-web3-storage"></a>`SMG-WEB3-STORAGE` — Upgradeable delegatecall proxy and implementation share non-canonical storage slot offsets outside ERC-1967 / ERC-7201 namespaces, causing storage corruption.
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Use canonical ERC-1967 storage slots for proxies and align upgradeable inheritance / ERC-7201 storage structs.

### <a id="smg-web3-uups-uninit"></a>`SMG-WEB3-UUPS-UNINIT` — An uninitialized upgradeable implementation allows any attacker to call `initialize()` directly on the logic contract and seize upgrade authority.
- **Severity:** `CRITICAL` | **Layer:** `web3`
- **Remediation:** Call `_disableInitializers()` inside the logic contract constructor so the implementation itself can never be initialized.

## xss (15 rules)

### <a id="smg-xss-001"></a>`SMG-XSS-001` — Untrusted input flows into `dangerouslySetInnerHTML`, `innerHTML`, unescaped template output, or HTML HTTP responses without an HTML sanitizer.
- **Severity:** `HIGH` | **Layer:** `xss`
- **Remediation:** Escape output contextually or sanitize HTML strictly (`DOMPurify`, `bluemonday`, `bleach.clean`, `ammonia`).

### <a id="smg-xss-002"></a>`SMG-XSS-002` — Direct DOM sink: innerHTML / outerHTML / document.write / insertAdjacentHTML with untrusted data.
- **Severity:** `HIGH` | **Layer:** `xss`
- **Remediation:** Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.

### <a id="smg-xss-003"></a>`SMG-XSS-003` — DOM XSS via location.href / window.open / anchor href allowing javascript: or data: URI.
- **Severity:** `HIGH` | **Layer:** `xss`
- **Remediation:** Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.

### <a id="smg-xss-004"></a>`SMG-XSS-004` — Angular bypassSecurityTrustHtml / bypassSecurityTrustUrl / bypassSecurityTrustScript on dynamic input.
- **Severity:** `HIGH` | **Layer:** `xss`
- **Remediation:** Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.

### <a id="smg-xss-005"></a>`SMG-XSS-005` — Svelte {@html ...} or Lit unsafeHTML() rendering untrusted content.
- **Severity:** `HIGH` | **Layer:** `xss`
- **Remediation:** Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.

### <a id="smg-xss-006"></a>`SMG-XSS-006` — jQuery .html() / .append() / $() selector XSS with untrusted input.
- **Severity:** `HIGH` | **Layer:** `xss`
- **Remediation:** Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.

### <a id="smg-xss-007"></a>`SMG-XSS-007` — Jinja2 /safe filter or Markup() or autoescape=False with untrusted data.
- **Severity:** `HIGH` | **Layer:** `xss`
- **Remediation:** Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.

### <a id="smg-xss-008"></a>`SMG-XSS-008` — Go html/template bypassed via template.HTML / template.JS / template.URL or text/template for HTML.
- **Severity:** `HIGH` | **Layer:** `xss`
- **Remediation:** Pass plain strings to `html/template` or sanitize HTML first with `bluemonday`.

### <a id="smg-xss-009"></a>`SMG-XSS-009` — PHP echo / print / <?= ?> outputting $_GET/$_POST/$_REQUEST without htmlspecialchars.
- **Severity:** `HIGH` | **Layer:** `xss`
- **Remediation:** Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.

### <a id="smg-xss-010"></a>`SMG-XSS-010` — Rails .html_safe or raw() on user-controlled string.
- **Severity:** `HIGH` | **Layer:** `xss`
- **Remediation:** Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.

### <a id="smg-xss-011"></a>`SMG-XSS-011` — JSP/Thymeleaf th:utext or Razor @Html.Raw() with untrusted input.
- **Severity:** `HIGH` | **Layer:** `xss`
- **Remediation:** Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.

### <a id="smg-xss-012"></a>`SMG-XSS-012` — JSON embedded in <script> tag without escaping </script> or U+2028/U+2029 (script breakout XSS).
- **Severity:** `HIGH` | **Layer:** `xss`
- **Remediation:** Escape `<` as `\u003c` (or use `serialize-javascript`) when serializing JSON inside `<script>` tags.

### <a id="smg-xss-013"></a>`SMG-XSS-013` — User-uploaded SVG/HTML served inline with Content-Type image/svg+xml or text/html without CSP sandbox.
- **Severity:** `HIGH` | **Layer:** `xss`
- **Remediation:** Context-escape or DOMPurify-sanitize all untrusted HTML/URLs and serve uploaded SVG/HTML with CSP sandbox.

### <a id="smg-xss-014"></a>`SMG-XSS-014` — Markdown renderer (marked/markdown-it/react-markdown) with raw HTML enabled and no sanitizer.
- **Severity:** `HIGH` | **Layer:** `xss`
- **Remediation:** Disable raw HTML in Markdown or pair with `rehype-sanitize` / `DOMPurify`.

### <a id="smg-xss-015"></a>`SMG-XSS-015` — setTimeout/setInterval with string argument constructed from untrusted input.
- **Severity:** `HIGH` | **Layer:** `xss`
- **Remediation:** Pass function callbacks instead of dynamic strings to timer APIs and sanitize untrusted DOM inputs.

## zip (6 rules)

### <a id="smg-zip-001"></a>`SMG-ZIP-001` — ZIP or TAR archive extractor writes entries using raw member paths without canonical destination containment checks (`starts_with`), permitting `../../` path traversal.
- **Severity:** `CRITICAL` | **Layer:** `zip`
- **Remediation:** Canonicalize every archive entry destination path, assert containment inside destination root, and bound extracted byte sizes.

### <a id="smg-zip-002"></a>`SMG-ZIP-002` — Tar extraction allows symlinks or hardlinks pointing outside destination directory.
- **Severity:** `CRITICAL` | **Layer:** `zip`
- **Remediation:** Reject symlink/hardlink archive entries escaping the target root and cap total uncompressed size and entry count.

### <a id="smg-zip-003"></a>`SMG-ZIP-003` — Archive decompression without max uncompressed size / entry count / compression ratio limit (Zip Bomb).
- **Severity:** `MEDIUM` | **Layer:** `zip`
- **Remediation:** Reject symlink/hardlink archive entries escaping the target root and cap total uncompressed size and entry count.

### <a id="smg-zip-004"></a>`SMG-ZIP-004` — Gzip/Brotli/Deflate HTTP request body decompression without max body size cap (decompression bomb).
- **Severity:** `MEDIUM` | **Layer:** `zip`
- **Remediation:** Enforce a strict decompressed byte cap (`maxOutputLength` / `io.LimitReader`) on all compressed inputs.

### <a id="smg-zip-005"></a>`SMG-ZIP-005` — Archive extraction preserves setuid/setgid/world-writable file mode bits from untrusted archive.
- **Severity:** `CRITICAL` | **Layer:** `zip`
- **Remediation:** Strip setuid/setgid/world-writable bits (`mode & 0o755`) or use `tar --no-same-permissions`.

### <a id="smg-zip-006"></a>`SMG-ZIP-006` — Nested archive recursion without depth limit.
- **Severity:** `MEDIUM` | **Layer:** `zip`
- **Remediation:** Enforce strict max archive recursion depth and cumulative extracted byte/file caps.
