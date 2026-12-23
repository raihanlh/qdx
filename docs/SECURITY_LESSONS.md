# Security Audit Lessons Learned (Runs 1–5)

This document captures the recurring security defect classes discovered across five iterative source-first security audits of `qdx`, why they happened, and the concrete invariants now enforced in code. AI agents should follow the compact rules in [AGENTS.md](../AGENTS.md).

## Audit Progression Summary

| Run | Total | Critical | High | Medium | Low | Primitives |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Run 1 | 63 | 0 | 0 | 20 | 43 | 1 |
| Run 2 | 47 | 0 | 2 | 7 | 38 | 1 |
| Run 3 | 35 | 0 | 4 | 4 | 27 | 3 |
| Run 4 | 39 | 0 | 3 | 12 | 24 | 3 |
| Run 5 | 41 | 0 | 1 | 7 | 33 | 0 |

---

## 1. Parser / Database Lexing Differentials & AST Round-Tripping

- **What failed:**
  - `sqlparser` checked the parsed AST, while the database executed rendered SQL (`stmt.to_string()`) or raw caller filter strings (`count_rows`, `browse_object`).
  - Function allow-list checks matched only the leaf identifier (`lower`), letting arbitrary schema-qualified functions (`evil.lower(...)`) pass.
  - Backslash-quote sequences inside plain `'...'` literals can be lexed differently by `sqlparser` vs. PostgreSQL (`standard_conforming_strings = on` vs. `off`).
  - Flat chains of operators (`|`, `COLLATE`, `UNION`, `RLIKE`, `REGEXP`, `XOR`) bypassed bracket-only depth limits and built deep ASTs before traversal caps ran.
- **Invariant enforced:**
  - Bound input size, nesting depth, and **all** operator symbols/keywords before parsing.
  - Reject any SQL (input or rendered) whose code-byte stream differs under `backslash_escapes = true` vs. `false`.
  - Re-parse every rendered statement and assert exact AST equality (`ensure_rendered_statement_matches`).
  - Accept only unqualified or `pg_catalog.`-qualified functions in readonly mode.
  - Never splice raw caller filter text into SQL after validating it separately.
- **Where it lives:** `crates/qdx-core/src/policy.rs`, `crates/qdx-pg/src/query.rs`.

## 2. Read-Only vs. Write Boundary Leaks in MongoDB

- **What failed:**
  - Pipeline validation (`$out`/`$merge`) ran only when `policy.readonly == true`, allowing an `allow_write` key on a single-database profile to write to *another* database via `$out: { db: ..., coll: ... }` or `$merge: { into: { db: ..., coll: ... } }`, including through `/explain` with `analyze = true`.
  - Write commands had only a client-side `tokio::time::timeout`, leaving the server running the write after the client returned.
- **Invariant enforced:**
  - Enforce cross-database `$out`/`$merge` prohibition in `ensure_pipeline_supported` under **both** readonly and write policies, including nested sub-pipelines.
  - Validate `/explain` whenever `analyze = true`, regardless of `policy.readonly`.
  - Issue MongoDB writes via `db.run_command` with server-side `"maxTimeMS"` alongside client timeouts.
- **Where it lives:** `crates/qdx-core/src/policy.rs`, `crates/qdx-mongo/src/query.rs`, `crates/qdx-remote/src/server.rs`.

## 3. PostgreSQL Timeout, Pool Hygiene & Error Sizing

- **What failed:**
  - Write-mode batches set `SET LOCAL statement_timeout` once before the loop, so an earlier statement (`SET statement_timeout = 0` or `RESET ALL`) could disable the timeout for later statements.
  - Dropping a batch on client `tokio::time::timeout` could leave an open transaction on a pooled connection recycled with `RecyclingMethod::Fast`.
  - Database error strings were copied unbounded, allowing a short readonly query (`repeat(...)`) to produce massive error allocations.
- **Invariant enforced:**
  - Re-issue `SET LOCAL statement_timeout` before **every** statement in a write-mode batch.
  - Use `RecyclingMethod::Clean`, send best-effort query cancellation (`cancel_token`), and permanently evict timed-out connections (`Object::take`) from the pool.
  - Truncate every PostgreSQL error field and the combined string on valid UTF-8 boundaries (`format_pg_error`).
- **Known upstream boundary:** `tokio-postgres` buffers a single wire `DataRow` frame before `FromSql` runs, so `qdx-pg`'s per-cell cap (`MAX_CELL_BYTES = 1 MiB`) and total byte budget (`MAX_RESULT_BYTES = 16 MiB`) apply immediately after that single frame is decoded.
- **Where it lives:** `crates/qdx-pg/src/query.rs`, `crates/qdx-pg/src/lib.rs`, `crates/qdx-pg/src/decode.rs`.

## 4. Vault Key Binding, URI Sanitization & SQL Export

- **What failed:**
  - `import_yaml` stripped `secret_key`, but `load_manifest` / `resolve_api_key` trusted whatever `secret_key` was stored in on-disk `remotes.yaml`, letting a tampered manifest read arbitrary vault entries (`mcp:access_token`, other profile URIs) and send them to an attacker-chosen URL.
  - `sanitize_uri` missed driver-specific secret query keys (`sslpassword`, `sslkey`, `passfile`, `tlsCertificateKeyFilePassword`, `authMechanismProperties`).
  - SQL export emitted plain `'...'` for strings containing backslashes, relying on `standard_conforming_strings = on`.
- **Invariant enforced:**
  - Accept `remote.secret_key` only when it equals the canonical key for that remote (`remote:<name>:api_key`).
  - Restrict `api_key_env` strictly to `QDX_REMOTE_[A-Z0-9_]+`.
  - Redact all secret-bearing driver query keys (case-insensitive, percent-decoded) in `sanitize_uri`.
  - Emit PostgreSQL `E'...'` syntax whenever an exported SQL string contains `\`.
- **Where it lives:** `crates/qdx-core/src/remote.rs`, `crates/qdx-core/src/secret.rs`, `crates/qdx-core/src/export.rs`.

## 5. Auth Throttling, Pre-Auth Resource Limits & Transport Trust

- **What failed:**
  - Per-IP auth-failure throttling ran *after* key verification, allowing unbounded API key guessing bursts.
  - Keep-alive trickle traffic and pre-handshake TLS connections could exhaust listener slots from a small number of peers (or multiple IPv6 `/128`s in one `/64`).
  - Remote API clients and MCP HTTP installers sent bearer tokens over unauthenticated plaintext `http://` (even on loopback), and non-loopback self-signed TLS certs carried only loopback SANs.
  - Namespace boundary checks trimmed the input before comparing, then passed the raw padded string to the driver.
- **Invariant enforced:**
  - Enforce per-IP auth failure lockouts **before** key verification.
  - Cap pre-auth TCP connections and TLS handshakes per IPv4 address / IPv6 `/64` prefix, alongside idle timeouts and hard max connection lifetimes.
  - Pass only the normalized namespace value downstream after boundary checks.
  - Refuse plaintext `http://` bearer-token transmission without explicit opt-in (`insecure_skip_verify` / `--allow-insecure-http`).
  - Support configurable `tls_sans`, regenerate certs if SANs are missing, warn/refuse `0.0.0.0` TLS without SANs, and verify `McpDaemonHandle::is_alive()` before writing HTTP MCP configs.
- **Where it lives:** `crates/qdx-remote/src/{server,tls,client}.rs`, `crates/qdx-mcp/src/{lib,tls,installer}.rs`, `crates/qdx/src/main.rs`, `crates/qdx-ui/src/{model,settings_view,workbench}.rs`.
