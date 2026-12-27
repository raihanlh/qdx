# AGENTS.md — Security & Engineering Rules for `qdx`

These rules are mandatory for AI coding agents and human contributors modifying `qdx`. Every rule below corresponds to a real vulnerability class caught and remediated during Security Audit Runs 1–5. See [docs/SECURITY_LESSONS.md](docs/SECURITY_LESSONS.md) for the full rationale and history, and [SECURITY.md](SECURITY.md) for user-facing security guarantees.

## 1. SQL Parsing, Policy & Read-Only Enforcement (`qdx-core/src/policy.rs`, `qdx-pg/src/query.rs`)

1. **Validate the exact string you execute.** Never validate raw caller SQL/filter text with `sqlparser` and then splice the raw text into a query. Always execute the rendered statement returned by `validate_sql_statements` (which re-parses the rendered output via `ensure_rendered_statement_matches` and asserts exact AST equality).
2. **Fail closed on backslash-quote and dollar-quote tag lexing differentials.** Plain `'...'` string literals containing backslash-quote sequences and dollar-quote tags containing `$` (e.g. `$a$b$`) can be lexed differently by `sqlparser` versus PostgreSQL (`standard_conforming_strings = on` vs `off`). Scan both readings and reject any input or rendered SQL where the emitted code stream differs, and reject any `Value::DollarQuotedString` whose tag contains `$` or is not a valid PostgreSQL tag.
3. **Bound complexity *before* parsing.** Count all operator symbols and keyword operators (including `COLLATE`, `AT TIME ZONE`, `UNION`, `INTERSECT`, `EXCEPT`, `CASE`, `CAST`, `RLIKE`, `REGEXP`, `XOR`, `DIV`, `MOD`) and bound nesting depth before calling `Parser::parse_sql`. Bound recursive AST walks (`SetExpr::SetOperation` and expressions) with an explicit depth limit.
4. **Match readonly function allow-lists strictly.** Allow only unqualified function names (`len == 1`) or `pg_catalog`-qualified names (`len == 2 && schema.eq_ignore_ascii_case("pg_catalog")`). Reject arbitrary schema-qualified calls (e.g. `public.lower(...)`, `evil.count(*)`).
5. **Re-parse filter and browse clauses cleanly.** Pass constructed `count_rows` queries through `validate_sql_statements` under a readonly policy, and return re-verified rendered SQL from `build_sql_browse_query`.
6. **Check every nested `Query` recursively.** `ensure_query_readonly` must walk every subquery (`Expr::Subquery`, `Expr::InSubquery`, `Expr::Exists`, `TableFactor::Derived`, `SetExpr::Query`, CTEs) up to `MAX_READONLY_WALK_DEPTH`, blocking nested data-modifying CTEs and `SELECT ... INTO`.

## 2. MongoDB Query & Pipeline Enforcement (`qdx-core/src/policy.rs`, `qdx-mongo/src/query.rs`)

1. **Enforce structural boundaries under *both* readonly and write policies.** `ensure_pipeline_supported` must run regardless of `policy.readonly`, recursively inspecting nested sub-pipelines (`$lookup`, `$unionWith`, `$facet`, etc.).
2. **Block cross-database `$out`, `$merge`, `$bulkWrite`, `$lookup`, `$unionWith`, and `$graphLookup`, and refuse `$bulkWrite` in readonly mode.** Reject any stage targeting another database via a `"db"` (or `$bulkWrite` `"ns"`/`"nsInfo"`) field (including inside nested sub-pipelines) on both `/query` and `/explain` (including `analyze = true`), even when `allow_write` is enabled.
3. **Fail closed in the MongoDB command classifier and cap input size.** Reject oversized MongoDB command JSON (`MAX_MONGO_INPUT_BYTES`) before `serde_json::from_str`, and never label unparsable JSON, non-object JSON, or unrecognized commands as `SafeRead`.
3. **Validate `/explain` whenever `analyze = true`.** Do not gate validation on `policy.readonly` alone; `/explain` with `analyze = true` executes the query/pipeline.
4. **Attach server-side `maxTimeMS`.** Client-side `tokio::time::timeout` alone lets MongoDB keep running writes. Pass `maxTimeMS` through `db.run_command` for write commands (`insert`, `update`, `delete`, etc.) alongside client timeouts.

## 3. PostgreSQL Driver, Timeouts & Memory Bounds (`qdx-pg/src/`)

1. **Re-assert `SET LOCAL statement_timeout` before every write-batch statement.** A prior `SET statement_timeout = 0` or `RESET ALL` in a write batch can otherwise clear the timeout for later statements.
2. **Never recycle timed-out pooled connections.** Use `RecyclingMethod::Clean` in `pool_config`. When a client-side `tokio::time::timeout` expires on a pooled connection, send a best-effort cancellation (`cancel_token`) and permanently evict the connection (`deadpool_postgres::Object::take`) so it is never returned with an open transaction.
3. **Bound database error text before formatting.** Truncate every PostgreSQL error field (`message`, `detail`, `hint`, non-DB source) on valid UTF-8 char boundaries before assembling error strings, so a small query like `repeat(...)` cannot allocate huge errors.
4. **Cap decoded cells and aggregate batch budgets — and note the upstream limit.** `qdx-pg` caps each decoded cell (`MAX_CELL_BYTES = 1 MiB`), enforces a single aggregate result byte budget (`MAX_RESULT_BYTES = 16 MiB`) and wall-clock deadline across all statements in a batch, and wraps catalog calls in `CATALOG_TIMEOUT` read-only transactions with cancel-and-evict on timeout. *Known upstream boundary:* `tokio-postgres` buffers a single wire `DataRow` frame before `FromSql` runs, so cell truncation applies immediately after that frame is received.

## 4. Secrets, Vault, Manifests & Export (`qdx-core/src/`)

1. **Bind on-disk `secret_key` references to their canonical key.** Never trust an arbitrary vault entry name loaded from `remotes.yaml` (or imported YAML). Accept `secret_key` only when it matches the entry's canonical key (e.g. `remote:<name>:api_key`).
2. **Restrict `api_key_env` names strictly.** Only allow `QDX_REMOTE_[A-Z0-9_]+` so shared manifests cannot exfiltrate unrelated environment variables (`AWS_SECRET_ACCESS_KEY`, `QDX_MCP_ACCESS_TOKEN`, etc.).
3. **Expand `sanitize_uri` for every driver secret key.** Redact all secret-bearing PostgreSQL and MongoDB query parameters (including `password`, `passfile`, `sslpassword`, `sslkey`, `tlsCertificateKeyFilePassword`, `authMechanismProperties`, tokens, secrets, and API keys), case-insensitively and after percent-decoding.
4. **Never rely on `standard_conforming_strings = on` during SQL export.** When a string literal contains `\`, emit PostgreSQL escape-string syntax (`E'...'`) with `\` doubled (`\\`) and `'` doubled (`''`).
5. **Enforce private file permissions and zero-secret rules.** Local config dirs use `0700`, credential/config files use `0600`. Wrap secrets in `SecretString` / `zeroize`, never log raw URIs, and never commit real credentials or keys.

## 5. Remote API, TLS & MCP Transport (`qdx-remote/`, `qdx-mcp/`, `qdx/`, `qdx-ui/`)

1. **Throttle failed authentication *before* key verification.** Per-IP failure tracking must reject locked-out peers before running key verification, so attackers cannot mount unbounded guessing bursts.
2. **Cap pre-auth connections by IPv4 address / IPv6 `/64` prefix.** Always pair global connection/handshake limits with per-peer caps, idle timeouts, and hard max connection lifetimes so one peer (or one IPv6 `/64`) cannot starve all listeners.
3. **Normalize namespaces and pass only the normalized value downstream.** Never check `trimmed` and then pass the raw padded string to the database driver.
4. **Never send bearer tokens over unauthenticated plaintext `http://` by default.** `HttpRemoteConnector` refuses plaintext `http://` (even on loopback) unless `insecure_skip_verify` is explicitly enabled; `qdx mcp install --transport http` requires explicit `--allow-insecure-http` for plaintext configs. Prefer `stdio` for local MCP clients and TLS for remote access.
5. **Require matching SANs for non-loopback TLS.** Support configurable `tls_sans` for both Remote API and MCP self-signed certificates, regenerate certs when requested SANs are missing, and warn/refuse binding `0.0.0.0` with loopback-only SANs.
6. **Verify daemon liveness, bound dynamic key cache staleness, and cap MCP `:param` expansion.** Check `McpDaemonHandle::is_alive()` before trusting `mcp_running_addr` or installing HTTP MCP configs, stop serving cached dynamic API keys once `api_keys.yaml` remains unreadable/corrupt past `MAX_STALE_KEY_CACHE_AGE`, and always substitute MCP `:params` via `substitute_named_params_bounded` with `MAX_MCP_QUERY_PARAMS`, `MAX_MCP_PARAM_VALUE_BYTES`, and `MAX_SQL_INPUT_BYTES`.

## 6. Workspace & Toolchain Guardrails

- **Do not edit `Cargo.toml` or `Cargo.lock`** unless explicitly requested.
- **`sqlparser = "0.64"`** does **not** enable the `visitor` feature (`Visit`/`Visitor` traits do not exist — write direct AST walkers).
- **`mongodb = "=3.10.2"`** has no `ClientOptions.socket_timeout` and no `Update::max_time` (use `db.run_command` with `"maxTimeMS"`).
- **Rust 2024** reserves `gen` as a keyword.
- **Disambiguate `.sum()`** on `usize` iterators with `.sum::<usize>()`.
- **Verify offline**: always run `CARGO_NET_OFFLINE=true cargo test --workspace --no-fail-fast` before finishing changes.
- **macOS local reinstalls**: always use `CARGO_NET_OFFLINE=true ./scripts/install-local.sh` instead of plain `cargo install`, so `~/.cargo/bin/qdx` keeps its stable `qdx-local` signature (`--identifier com.qdx.app`) and the login Keychain ACL survives rebuilds without re-prompting.

## 7. Multi-Database Security Invariants (ClickHouse, DuckDB, MySQL, Redis, SQLite)

1. **DuckDB (`qdx-core/src/policy.rs`, `qdx-duckdb/src/query.rs`)**:
   - Count `{` / `}` in `sql_paren_depth_in` and `LAMBDA` in `SQL_KEYWORD_OPERATORS` before parsing.
   - Refuse `INSTALL`, `LOAD`, `ATTACH`, `DETACH`, `COPY`, `CREATE SECRET`, and external-access/extension `SET` settings under **every** policy (readonly and read-write).
   - Check `text.len() > MAX_CELL_BYTES` *before* `serde_json::from_str` for JSON cells, measure composite `DuckValue`s iteratively before building JSON, and charge `DataValue::Json` by in-memory tree estimate (not serialized length).
2. **ClickHouse (`qdx-core/src/policy.rs`)**:
   - Check forbidden functions on rendered SQL (including `INSERT ... SELECT` and `CREATE ... AS SELECT`) under **every** policy.
   - Enforce a strict local-engine allow-list (`Memory`, `MergeTree`, `TinyLog`, etc.) and refuse external `CREATE DICTIONARY SOURCE(...)` and `INTO OUTFILE` / `FROM INFILE`.
3. **Cross-driver database confinement (`qdx-core`, `qdx-remote`, `qdx-mcp`)**:
   - When `show_all_databases == false` and a profile configures a database, enforce `ensure_sql_confined_to_database` on `/query`, `/explain`, `run_query`, `explain_query`, and `export_query_result`.
4. **MySQL / SQLite / Redis / DBeaver / TLS**:
   - **MySQL**: `Prefer` falls back to plaintext **only** on `NoClientSslFlagFromServer` (with logging); `EXPLAIN` outline parsing is iterative and capped (`MAX_OUTLINE_DEPTH`, `MAX_OUTLINE_LINES`).
   - **SQLite**: charge `ByteBudget` *per cell* during `decode_row` before copying, and cap `SQLITE_LIMIT_COLUMN`.
   - **Redis**: enforce `MAX_REPLY_DEPTH` (64) across reply decoding; refuse `KEYS` and bound/preflight bulk reads (`LRANGE`/`ZRANGE`/`GETRANGE`/`XRANGE`/`MGET`/`HGETALL`/`SMEMBERS`/`GET`).
   - **DBeaver & Remote**: map Connector/J SSL spellings and fail closed to `VerifyFull` on unrecognized mode values (and when no explicit mode key is present); roll back the vault secret if `add_remote --replace` fails to save `remotes.yaml`; bucket TLS pre-handshake connections by IPv6 `/64` and extract embedded IPv4 from NAT64 `64:ff9b::/96` addresses in `peer_bucket_ip`.
5. **Run 11 Tightened Invariants**:
   - **DuckDB**: lock down `enable_external_access = false` + `lock_configuration = true` on **every** connection (plus `disabled_filesystems = 'LocalFileSystem'` on readonly and `:memory:` connections); block `read_csv`/`read_parquet`/`read_json`/`glob`/`*_scan` functions under every policy; charge `ByteBudget` per cell inside `decode_row` and bound `CellKind::Json` tree memory both before and after `serde_json::from_str`.
   - **SQLite**: keep `SQLITE_LIMIT_ATTACHED = 0` and refuse `ATTACH`/`DETACH`/`VACUUM INTO` under every policy.
   - **SQL policy & confinement**: emit MySQL executable comments (`/*! ... */`) and optimizer hints (`/*+ ... */`) in `scan_sql_code`; walk `Expr::MatchAgainst` `match_value`; fail closed in `ensure_sql_confined_to_database` across `SHOW`/`DESCRIBE`/`EXPLAIN`/`JOIN ON`/subqueries and default unset profile DBs to `"default"` (ClickHouse) / `"main"` (SQLite/DuckDB), applying confinement to remote and MCP `count_rows` and `browse` filters as well.
   - **Redis**: require bounded `COUNT <= max_rows` on `SCAN`/`HSCAN`/`SSCAN`/`ZSCAN`, bound `HGET`/`HSTRLEN`/`SDIFF`/`SUNION`/`SINTER`/`ZDIFF`/`ZUNION`/`ZINTER`/`SORT`/`SORT_RO`/`XREAD`/`XREADGROUP`/`LPOP`/`RPOP`/`LINDEX`/`SRANDMEMBER`/`HRANDFIELD`/`ZRANDMEMBER`, refuse `DUMP`, and classify `CONFIG GET`/`ACL GETUSER`/`ACL LIST`/`ACL LOG` as `Destructive`.
   - **Formatter**: use O(kw.len()) prefix matching and early `MAX_SQL_INPUT_BYTES` bailout in `format_query` (and reject oversized inputs in MCP `format_query`).
6. **Run 12 Tightened Invariants**:
   - **SQL confinement & write-policy host guards**: `ensure_sql_confined_to_database` fails closed on unknown `Expr`/`TableFactor`, walks `SetExpr::Table` / data-modifying CTEs / `fetch`, rejects `pipe_operators`, and compares MySQL database names case-sensitively (`first == allowed`). Refuse PostgreSQL `COPY` and MySQL `INTO OUTFILE` / `INTO DUMPFILE` under **every** policy.
   - **DuckDB**: set `memory_limit = '256MB'`, `threads = 2`, and `max_temp_directory_size = '64MB'` before `lock_configuration = true`; block `read_*`/`*_scan`/`*_attach`/`*_query`/`*_metadata`/`parquet_*`/`iceberg_*`/`delta_*`/`http_*`/`s3_*`/`azure_*`/`gcs_*`/`copy_*`/`load_*`/`install_*`/`enable_*`/`disable_*`/`pragma_*`, `current_setting`/`duckdb_secrets`, and external/resource `PRAGMA`s under every policy.
   - **SQLite**: cap `SQLITE_LIMIT_LENGTH` at `2 * MAX_CELL_BYTES` (2 MiB) and enforce/re-assert `PRAGMA hard_heap_limit = 67108864` (64 MiB) on every call.
   - **Schema confinement**: MySQL and ClickHouse `introspect_schema` filter by `database` when `show_all_databases == false`, and remote `/schema` + MCP `list_schemas` filter namespaces defensively.
   - **Redis**: `ensure_bounded` fails closed for unknown `SafeRead` commands, sizes `MGET`/`HMGET` values via `STRLEN`/`HSTRLEN`, bounds `LPOS`/`GEOSEARCH`, refuses `XINFO ... FULL`/`JSON.GET`/`JSON.OBJKEYS`, restricts `SCAN MATCH` to plain prefix ≤ 64 bytes, and filters `scan_keys` client-side without sending `MATCH`.
   - **Remote auth throttle**: `AuthFailureLimiter` buckets by `peer_bucket_ip` (IPv6 `/64`, NAT64) and fails closed when saturated after pruning.
7. **Run 13 Tightened Invariants**:
   - **ClickHouse**: enforce `CLICKHOUSE_ALLOWED_ENGINES` fail-closed on `ENGINE = ...` (and `CREATE`/`ATTACH ... ENGINE ...`) rejecting quoted, parenthesised, or non-bare engine identifiers.
   - **PostgreSQL write policies**: refuse `dblink`/`dblink_*`/`*_fdw_*`, host-file functions (`pg_read_file`, `pg_ls_dir`, `lo_import`, `lo_export`, etc.), and FDW DDL (`CREATE FOREIGN DATA WRAPPER`/`SERVER`/`USER MAPPING`/`FOREIGN TABLE`, `IMPORT FOREIGN SCHEMA`) under every policy.
   - **SQL confinement**: walk `Select` clauses (`DISTINCT ON`, `TOP`, `CONNECT BY`, `CLUSTER BY`, `DISTRIBUTE BY`, `SORT BY`, `NAMED WINDOW`) and `ALTER TABLE ... RENAME TO/AS`.
   - **Redis**: check `MEMORY USAGE` bytes (`<= MAX_RESULT_BYTES`) before collection reads (`LRANGE`/`ZRANGE`/`XRANGE`/`HSCAN`/`SSCAN`/`ZSCAN`/`LPOP`/`RPOP`/`SRANDMEMBER`/`HRANDFIELD`/`ZRANDMEMBER`/`LINDEX`/`SORT`/`XREAD`/`XREADGROUP`, plus `HGETALL`/`SMEMBERS`/`SDIFF`/`SUNION`/`SINTER`/`ZDIFF`/`ZUNION`/`ZINTER`); skip collection previews > `MAX_CELL_BYTES` in `describe_chunk` and chunk `browse_object` reads so `MAX_RESULT_BYTES` stops further pipelines; guard `shape_reply` against zero-argument `MGET`/`HMGET`/`SMISMEMBER`.
