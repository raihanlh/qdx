# qdx — Architecture & Design

`qdx` is a fast, lightweight, universal database connector built in **Rust** and **GPUI**, exposing one core engine across three first-class surfaces: a native **Desktop Workbench**, a **CLI**, and an **MCP Server**.

Built-in drivers cover **PostgreSQL**, **MongoDB**, **Redis (+Valkey / Dragonfly)**, **SQLite**, **ClickHouse**, **MySQL**, **MariaDB**, and **DuckDB** behind a single extensible `DatabaseDriver` trait boundary.

---

## 1. Product Principles

1. **Speed over bloat:** Native GPU-rendered UI (`gpui` + `gpui-component`) targeting <50ms launch and 120fps virtualized scrolling over 100k+ rows — zero JVM or Electron overhead.
2. **One binary, three surfaces:** Desktop GUI, CLI, and MCP share the exact same connection profiles, drivers, query runner, and safety guardrails.
3. **Keyboard-first (`⌘K`):** Every table, collection, connection, saved query, and MCP config copy is reachable in a few keystrokes.
4. **Safe by default:** Production profiles and the MCP server enforce read-only execution unless explicitly unlocked or opted in. Inline grid edits are staged locally before applying.
5. **Driver-extensible core:** Relational and document databases share a normalized schema/result model without hiding native features (SQL vs. MQL, tabular grid vs. BSON/JSON document tree).

---

## 2. Workspace & Crate Architecture

```mermaid
flowchart TB
    Bin["qdx (single binary entrypoint)"]
    UI["qdx-ui (GPUI + gpui-component)"]
    CLI["qdx-cli (clap v4)"]
    MCP["qdx-mcp (rmcp stdio / HTTP)"]
    Core["qdx-core (DatabaseDriver, SchemaTree, QueryResult, Keychain, Policy)"]
    PG["qdx-pg (tokio-postgres + rustls)"]
    Mongo["qdx-mongo (mongodb + bson)"]
    Redis["qdx-redis (redis + rustls)"]
    SQLite["qdx-sqlite (rusqlite bundled)"]
    CH["qdx-clickhouse (reqwest HTTP + rustls)"]
    MySQL["qdx-mysql (mysql_async + rustls/ring)"]
    Duck["qdx-duckdb (duckdb bundled)"]

    Bin --> UI
    Bin --> CLI
    Bin --> MCP
    UI --> Core
    CLI --> Core
    MCP --> Core
    Core --> PG
    Core --> Mongo
    Core --> Redis
    Core --> SQLite
    Core --> CH
    Core --> MySQL
    Core --> Duck
```

### Crate Responsibilities

| Crate | Purpose | Key Dependencies |
| --- | --- | --- |
| `crates/qdx-core` | Core abstractions & state: `DatabaseDriver` async trait, `DriverCapabilities` flags (`SQL`, `DOCUMENT`, `KEY_VALUE`, `EXPLAIN`, `TRANSACTIONS`, `SCHEMA_STRICT`, `FOREIGN_KEYS`), unified `SchemaTree` (`Namespace` -> `Container` -> `Field`/`Index`), `QueryResult` (`Tabular` \| `Documents` \| `Mutation`), normalized `DataValue` enum, TOML connection profiles, OS keychain credential storage, in-memory `SecretString`/`RedactedUri` hygiene, and multi-dialect `readonly`/danger policy. | `tokio`, `serde`, `toml`, `keyring`, `sqlparser`, `zeroize`, `thiserror` |
| `crates/qdx-pg` | PostgreSQL driver: connection pooling, TLS, `pg_catalog` / `information_schema` introspection, typed column decoding, `EXPLAIN (ANALYZE, FORMAT JSON)`, and `SET TRANSACTION READ ONLY` enforcement. | `tokio-postgres`, `deadpool-postgres`, `rustls` |
| `crates/qdx-mongo` | MongoDB driver: SRV/TLS URI connections, database/collection/index introspection, `find` and `aggregate` execution, schema sampling for tabular view + native BSON/JSON document view, and read-only operation allowlisting. | `mongodb`, `bson`, `futures` |
| `crates/qdx-redis` | Redis / Valkey / Dragonfly driver: `redis://`/`rediss://`/`valkey://`/`valkeys://` connections, bounded `SCAN` key-prefix browsing, RESP decoding, and strict readonly command allowlisting. | `redis`, `rustls` |
| `crates/qdx-sqlite` | SQLite embedded file driver: `SQLITE_OPEN_READ_ONLY` (no `SQLITE_OPEN_URI`), `PRAGMA query_only`, `SQLITE_LIMIT_ATTACHED = 0`, `SQLITE_DBCONFIG_DEFENSIVE`, `EXPLAIN QUERY PLAN`, and interrupt-handle timeouts. | `rusqlite` (bundled) |
| `crates/qdx-clickhouse` | ClickHouse HTTP(S) driver: header-only auth (`X-ClickHouse-User`/`X-ClickHouse-Key`), no redirects, server-side `readonly=1` + row/time guards, streaming 16 MiB cap, and SSRF table-function blocking. | `reqwest`, `rustls`, `serde_json` |
| `crates/qdx-mysql` | MySQL & MariaDB driver: shared wire-protocol client on `rustls`/`ring`, `START TRANSACTION READ ONLY`, per-call connections with `KILL QUERY` on timeout, and strict readonly SQL allowlisting. | `mysql_async`, `rustls` |
| `crates/qdx-duckdb` | DuckDB embedded analytical driver: `AccessMode::ReadOnly`, `enable_external_access = false`, `lock_configuration = true`, `EXPLAIN (FORMAT JSON)`, interrupt-handle timeouts, and external table-function blocking. | `duckdb` (bundled) |
| `crates/qdx-ui` | Native desktop UI built with `gpui-kit` (GPUI + `gpui_kit::component`). Uses a clean Tokio async runtime bridge so network/DB I/O stays off GPUI's foreground render thread. | `gpui-kit` |
| `crates/qdx-cli` | Scriptable CLI (`connections`, `schema`, `query`, `export`) with `--format table\|json\|jsonl\|csv`, stdin query piping, and predictable exit codes. | `clap` (v4), `comfy-table`, `csv` |
| `crates/qdx-mcp` | Official Rust MCP SDK server over `stdio` (and optional Streamable HTTP). **Safe-tools-only by design** (exposes all non-dangerous `qdx` tools; structurally excludes mutating/destructive, credential, and host-filesystem tools), with bounded row caps and query timeouts. | `rmcp`, `rmcp-macros`, `schemars` |
| `crates/qdx` | Root binary router: `qdx` launches GPUI; `qdx <subcommand>` runs CLI; `qdx mcp` starts the MCP server. | — |

---

## 3. Simple & Modern UI/UX Design (GPUI)

Inspired by **Zed**, **Linear**, and **TablePlus** — calm surfaces, crisp typography, clear status indicators, and zero DBeaver-style toolbar clutter.

### 3-Zone Desktop Layout & Resizable Panels

All workspace panes are built with `gpui-component` `h_resizable` / `v_resizable` split containers with smooth drag handles (double-click any handle to reset to its default size; custom sizes persist locally per workspace):

1. **Left Sidebar (`240px` default, resizable `180px–420px`, collapsible)**
   - **Connection Header + `+` Button:** Header row with `Connection` label and a right-aligned **`+`** button (also accessible via `⌘K` -> `New Connection`). Opens a lightweight **New Connection** sheet with a **searchable Driver Selector dropdown** displaying each database's **official SVG logo** and category (`PostgreSQL`, `MongoDB`, `Redis` (+Valkey/Dragonfly), `SQLite`, `ClickHouse`, `MySQL`, `MariaDB`, and `DuckDB` all active), URI paste or individual fields (or file path for `SQLite`/`DuckDB`), environment tag (`local` / `staging` / `prod` — `prod` auto-enables `readonly`), **Test Connection**, OS keychain secret storage, and an **`Import from DBeaver…`** flow (selectable checklist with official logos, detected env tags, and an opt-in **"Import saved passwords to OS Keychain"** checkbox).
   - **Connection Switcher Pill:** Displays active connection name, official driver logo & version label, environment dot (`green` local, `amber` staging, `red` prod), and an instant **Read-Only Lock** toggle.
   - **Quick Filter Input:** Filters schemas, tables, views, or collections live as you type.
   - **Unified Schema Tree:**
     - *PostgreSQL:* Schemas (`public`, `analytics`) -> Tables, Views, Materialized Views.
     - *MongoDB:* Databases -> Collections (with estimated doc count badge).

2. **Main Workbench**
   - **Unified Tab Strip:** Minimal horizontal tabs mixing **Object Browse Tabs** (`⊞` / `{}`) and **Query Tabs** (`>_`), with a **`+`** button on the strip (`⌘T`) to open a new query tab and an **Open in Query ↗** handoff from any browse tab.
   - **Object Browse Mode:** Single-line inline filter (`status = 'active' ORDER BY created_at DESC` for PG, or `{ "event": "checkout" }` for MongoDB) + expandable scratchpad (`150px` default, vertically resizable `96px–420px`) + `Table` / `JSON` toggle.
   - **Multi-Table Query Panel (SQL JOINs / CTEs & MongoDB `$lookup`):**
     - *Action Toolbar:* Connection/schema badge, live query risk badge (`Safe Read` / `Mutating` / `⚠ Destructive`), quick templates (multi-table `JOIN`, `CTE`, multi-statement scripts, Mongo `$lookup` aggregation pipelines), **Format**, **Explain**, and **Run (`⌘↵` / Run Selection)**.
     - *MCP Draft Tabs (`✦`):* Queries created by an AI agent via MCP's `draft_query` tool open in the Query Panel with an **`MCP Draft`** badge and agent rationale banner so the user can inspect, edit, and choose whether to execute them manually (MCP never auto-executes drafts).
     - *Smart Editor (`210px` default, vertically resizable `110px–460px` via `v_resizable`):* Synced line-number gutter, **FK-aware Join / `$lookup` Hint Bar** (introspected from `pg_catalog` foreign keys or Mongo collections — click a chip to insert a `JOIN` or `$lookup` stage), and an auto-detected **Named Parameters Strip** (`:param` pills for tweaking filters without editing code).
     - *Multi-Result & Plan Sub-Tabs:* Supports multiple result sets from multi-statement scripts (`Result 1`, `Result 2`), a structured **Explain Plan** tree (`EXPLAIN FORMAT JSON` / Mongo `.explain()`), and per-tab **History** with one-click restore, plus in-result search and CSV/JSON export.
     - *Dangerous Query Detection & Warning `AlertDialog`:* `qdx-core` classifies every query into `SafeRead`, `Mutating`, or `Destructive` before execution (flagging `DROP`, `TRUNCATE`, `DELETE`/`UPDATE` without `WHERE`, `ALTER ... DROP`, `GRANT`/`REVOKE`, `COPY ... PROGRAM`, Mongo `drop*`, `deleteMany({})`, `$out`/`$merge`, or any mutation on `prod`). If the profile is `readonly`, execution is blocked with a clear explanation; otherwise, triggering a dangerous query opens a non-overlay-closable `gpui-kit` **`AlertDialog`** naming the connection and verb (e.g., `Run destructive query on "prod-app"?`), listing each detected hazard, previewing the exact query, and requiring typed confirmation of the connection name (`prod-app`) for `Destructive` or `prod` mutations.
   - **Data Viewport:**
     - **Virtualized 120fps Data Grid:** Typed column headers, subtle alternating or hairline row dividers, sticky primary key column, keyboard cell navigation.
     - **Document / Tree Toggle (MongoDB & JSONB):** Instant switch between inferred **Table View** and formatted **JSON/Document View**.
   - **Single-Line Status Bar:** Connection & environment, query duration (`14 ms`), returned/total rows, pagination controls, and read-only indicator.

3. **Right Inspector Drawer (`320px` default, resizable `240px–520px`, toggleable)**
   - Inspects the selected row or full JSON/BSON document cleanly without horizontal table scrolling.
   - Shows column/field metadata (data type, nullability, indexes, foreign keys) and supports cell-level editing when unlocked.

4. **Command Palette (`⌘K`) & Staged Edit Bar**
   - **`⌘K` Palette:** Jump to any table/collection, create a **New Connection**, **Import Connections from DBeaver**, open **Settings (`⌘,`)**, switch connections, toggle `readonly` mode, run saved queries, or **Copy MCP Server Config** for Claude/Cursor/Antigravity.
   - **Staged Edit Bar:** Inline edits accumulate locally in a compact floating pill (`2 staged edits · Preview SQL · Discard · Apply`) instead of mutating live data immediately.

5. **Settings Window (`⌘,`)**
   - Built with `gpui_kit::component::setting::Settings`: searchable left category sidebar (`General`, `Table`, `Editor`, `Fonts & Themes`, `Security`, `Connections`, `Keymap`, **`MCP`**, `About`) and grouped right-hand panels.
   - **MCP Settings Page:**
     - *MCP Server:* `Enable MCP Server` toggle, live status row (`MCP Server is Running on 127.0.0.1:28430`, connected client count, **`Activity`** log drawer), and `Preferred Port` numeric input (`28430`, unassigned by IANA and outside OS ephemeral ranges, with automatic next-port fallback if already bound).
     - *Security:* `Allow remote access (TLS)` toggle (OFF by default — binds strictly to `127.0.0.1`; enabling unlocks **`Export Certificate…`** for self-signed TLS on remote clients) and `Approval needed for unsafe query` toggle (ON by default — enforces human review / `AlertDialog` approval for unsafe queries).
     - *Client Setup:* `Auto-generate Access Token for qdx-mcp` toggle (generates a local bearer token stored in the **OS Keychain** and keeps it across restarts; disabling uses `QDX_MCP_ACCESS_TOKEN`), one-click **Add / Remove** buttons for local coding agents (**Claude Code**, **Codex**, **Cursor**, **Antigravity**, **Others…**), and **`Manual Setup…`** for copying JSON/CLI snippets.

---

## 4. CLI Design

The CLI shares the same TOML profiles and keychain credentials as the GUI:

```bash
# Manage connection profiles (secrets stored in OS keychain, never plaintext TOML).
# TLS: with no --tls flag and no `sslmode=` URI parameter, a profile is saved with
# `require` (encrypted, never downgraded to plaintext) -- or `verify-full` for --env prod,
# which additionally validates the server certificate and host name. Pass `--tls prefer`
# only for loopback/dev servers without TLS or other trusted networks: it silently falls
# back to a plaintext connection when the server refuses TLS.
qdx connections add prod-pg --driver postgres --uri "postgres://readonly@db.example.com:5432/app" --read-only --env prod --tls verify-full
qdx connections add local-mongo --driver mongo --uri "mongodb://localhost:27017/events" --env local --tls prefer
qdx connections list

# Import connections from a local DBeaver workspace (reads data-sources.json;
# optionally decrypts Community credentials-config.json strictly in memory with
# zeroize into the OS Keychain, falling back to metadata-only if master-password/Enterprise)
qdx connections import dbeaver --dry-run
qdx connections import dbeaver
qdx connections import dbeaver --no-passwords
qdx connections import dbeaver --path ~/Library/DBeaverData/workspace6/General/.dbeaver

# Inspect schema (PG tables/columns or Mongo collections/sampled fields)
qdx schema prod-pg
qdx schema prod-pg users --format json
qdx schema local-mongo orders

# Execute queries (flags or stdin)
qdx query prod-pg "SELECT id, email, plan FROM users WHERE active = true LIMIT 25" --format table
qdx query local-mongo '{"find": "orders", "filter": {"status": "paid"}, "limit": 20}' --format jsonl
cat report.sql | qdx query prod-pg --format csv > report.csv

# Direct export
qdx export prod-pg users --where "created_at >= now() - interval '7 days'" --format csv -o users.csv

# Inspect & run user-reviewed drafts created by MCP (`draft_query`)
qdx draft list
qdx draft run <draft-id>   # prompts for confirmation on dangerous queries; fails (exit 3) non-interactively
```

`--tls` accepts `prefer`, `require`, `disable`, or `verify-full` (a `sslmode=` URI parameter is also honoured, and `--tls` takes precedence over it). When neither is given, a new profile is saved with `require` — or `verify-full` when `--env prod` is set. `require` encrypts the connection but does not validate the server certificate; `verify-full` also verifies the certificate chain and host name; `prefer` is the only mode that silently falls back to plaintext when the server refuses TLS, so keep `--tls verify-full` explicit on production profiles as shown above.

Exit codes: `0` success, `1` query/runtime error, `2` usage/config error, `3` blocked by read-only policy.

---

## 5. MCP Server Design (`qdx mcp`)

`qdx mcp` exposes database context to AI coding agents via `rmcp` over `stdio` (the default, keyless transport) or a local Streamable HTTP daemon (`127.0.0.1:28430`, unassigned by IANA and outside macOS/Linux ephemeral ranges, configurable in **Settings → MCP** with automatic next-port fallback if bound):

- **Local-First Auth & TLS:** When the local HTTP daemon is enabled, `qdx` binds strictly to `127.0.0.1` by default and authenticates clients with a bearer token generated once and stored in the **OS Keychain** (`QDX_MCP_ACCESS_TOKEN` env fallback when auto-generation is off); it is kept across restarts and is not revoked when a client install is removed. Remote access is opt-in via **Allow remote access (TLS)** (`--tls`) with an exportable self-signed certificate.
- **One-Click Client Setup & Activity Log:** `qdx mcp install <claude-code|codex|cursor|antigravity>` (and the **Settings → MCP** buttons) writes/removes local MCP entries safely, while the **Activity** log records timestamped tool calls, targets, and latencies. Installs default to the keyless `stdio` transport; opting into `qdx mcp install … --transport http` (or installing from **Settings → MCP** while the HTTP server is enabled) embeds a plaintext copy of the bearer token in the client configuration file — see section 7.

**Policy:** Every non-dangerous `qdx` capability is exposed through `qdx mcp`, while dangerous tools are never registered and cannot be invoked over MCP.

### Exposed Safe Tools

| Tool | Description | Safety / Guardrails |
| --- | --- | --- |
| `list_connections` | Lists configured profile names, driver types, env tags, and `readonly` flags. | Never returns passwords, tokens, Keychain items, or raw connection URIs. |
| `test_connection` | Pings a configured profile and returns server version and latency ms. | Configured profiles only (no arbitrary URI probing). |
| `list_schemas` | Lists databases/schemas and their tables, views, or collections. | Metadata only. |
| `describe_object` | Returns columns, types, primary/foreign keys, and indexes (PG) or sampled schema + indexes (Mongo). | Bounded sample size for schemaless collections. |
| `suggest_joins` | Discovers foreign-key relationships across tables to assist multi-table `JOIN` / `$lookup` queries. | Read-only catalog metadata. |
| `get_object_stats` | Returns estimated row/document counts and table/collection/index sizes. | Metadata only; avoids full-table scans. |
| `run_query` | Executes read-only SQL (`SELECT` / `WITH ... SELECT`) or read-only Mongo `find`/`aggregate`, with named `:params`. | Enforces `SET TRANSACTION READ ONLY` (PG) and allowlisted read-only stages (Mongo); bounded row limit (default 100, max 1000) and timeout (default 10s). |
| `explain_query` | Returns execution plan (`EXPLAIN (FORMAT JSON)` for PG, `.explain()` for Mongo). | Safe plan inspection (`ANALYZE` disabled so no side-effect execution). |
| `sample_rows` | Quickly fetches N sample rows/documents from a target table or collection. | Hard-capped at 50 rows. |
| `count_rows` | Returns a filtered row/document count for a table or collection. | Read-only + query timeout enforced. |
| `format_query` | Formats SQL or MQL query text cleanly. | Pure in-memory formatter; no DB or FS side effects. |
| `export_query_result` | Returns bounded query results formatted as `json`, `jsonl`, `csv`, or `markdown`. | Returns formatted text in-memory only; never writes to arbitrary host paths. |
| `list_saved_queries` | Lists user-saved query snippets and named parameter templates. | Read-only; omits any sensitive notes if marked private. |
| `list_query_history` | Lists recent query history entries for configured connections. | Read-only; bounded recent window. |
| `draft_query` | Creates a local, user-reviewable query draft (title, SQL/MQL, named `:params`, agent rationale, and risk classification/hazards) that opens in the `qdx` UI / CLI for the user to inspect and run manually. | **Never executes the query**; all mutations/DDL still require explicit user execution and pass dangerous-query detection + `AlertDialog` confirmation. |

### Excluded Dangerous Tools (Blocked from MCP — GUI/CLI Only)

The following operations are **never exposed as MCP tools** and are rejected by `qdx-core` policy whenever invoked from the MCP layer (note: MCP may *draft* a query for human review via `draft_query`, but can **never** execute mutating or destructive statements directly):

- **Mutating & Destructive DB Ops:** `INSERT`, `UPDATE`, `DELETE`, `DROP`, `TRUNCATE`, `ALTER`, `CREATE`, `GRANT`, `REVOKE`, `VACUUM`, `COPY ... PROGRAM` (PostgreSQL, enforced by statement AST/policy + `SET TRANSACTION READ ONLY`); `insert*`, `update*`, `delete*`, `drop*`, `createIndex`/`dropIndex`, `renameCollection`, `$out`, `$merge`, `$function`, `$where`, and admin `runCommand` (MongoDB, enforced by strict allowlist).
- **Credentials & Profile Mutations:** Adding, editing, or deleting connection profiles; reading Keychain secrets or raw URIs; importing DBeaver workspaces or decrypting `credentials-config.json`.
- **Host & Network Escapes:** Writing arbitrary local files to disk, running shell/SSH commands, or connecting to unconfigured ad-hoc URIs (MCP can only target user-configured profiles).

### Resources

- `qdx://connections` — JSON summary of available profiles (sanitized).
- `qdx://schema/{connection}/{object}` — Cached or live DDL/schema summary for an object.
- `qdx://drafts` — Pending MCP-created query drafts awaiting user review.

### Client Integration Example

The default client integration is the keyless `stdio` transport — the generated entry contains only the `qdx mcp` command and no bearer token:

```json
{
  "mcpServers": {
    "qdx": {
      "command": "qdx",
      "args": ["mcp", "--connections", "local-pg,local-mongo"]
    }
  }
}
```

---

## 6. Build Phases

1. **Phase 1 — Core + Drivers + CLI:** Workspace setup, `qdx-core` traits, OS keychain profile store & DBeaver workspace importer (`data-sources.json` + opt-in Keychain password migration), `qdx-pg`, `qdx-mongo`, and `qdx-cli` with integration tests against Postgres & Mongo.
2. **Phase 2 — MCP Server:** `qdx-mcp` using `rmcp`, read-only policy enforcement, tool/resource schemas, and inspector verification.
3. **Phase 3 — GPUI Desktop App:** `qdx-ui` (single `gpui-kit` dependency following `gpui-kit` coding & design guides) with Tokio bridge, 3-zone resizable workbench, virtualized `DataTable` + document JSON viewer, Multi-Table Query Panel, **Import from DBeaver** checklist dialog, **Settings (`⌘,`)** window (with MCP Server / Security / Client Setup & Activity log), inspector drawer, `⌘K` palette, and staged edits.
4. **Phase 4 — Polish & More Drivers:** SSH tunneling, saved query snippets, import/export flows, and additional drivers (SQLite, MySQL, Redis).

---

## 7. Open-Source, Privacy & Secret Hygiene

`qdx` is MIT-licensed open-source software designed so **no sensitive data can leave the user's machine or leak into logs, errors, MCP responses, or git history**:

1. **Zero Telemetry & Offline-First Defaults:**
   - No analytics, crash uploads, update beacons, or external license servers.
   - Network traffic occurs strictly to configured databases (and optional localhost `127.0.0.1` / opt-in TLS MCP daemon).
2. **In-Memory & On-Disk Secret Pipeline:**
   - Passwords, SSH passphrases, and the canonical MCP access token live exclusively in the **OS Keychain** (`keyring`), never in `connections.toml` or `settings.toml`.
   - **MCP client installs — `stdio` by default, keyless:** `qdx mcp install <client>` (and the **Settings → MCP** buttons while the HTTP server is off) writes only the `qdx mcp` command, so no token leaves the Keychain.
   - **Opt-in exception — `--transport http`:** `qdx mcp install <client> --transport http` (or installing from **Settings → MCP** while the HTTP server is enabled) embeds a `0600` plaintext copy of the active MCP bearer token (`Authorization: Bearer …`) in the third-party client configuration file — e.g. `~/.claude.json`, `~/.cursor/mcp.json`, `~/.codex/config.toml`. The token is not rotated by restarts and is not revoked when the entry is removed, so treat those files as secrets: never commit them to dotfiles repositories or sync them through public or shared channels.
   - Local config directories enforce `0700` and files enforce `0600` on Unix.
   - All secrets are wrapped in `secrecy::SecretString` (`zeroize` on drop) with redacted `Debug`/`Display` implementations.
   - Connection URIs pass through `RedactedUri`, scrubbing `user:password@` and query-parameter tokens before entering `tracing` logs, CLI stderr, UI status bars, or error messages.
3. **Repository & CI Guardrails:**
   - `.gitignore` blocks `.env*`, private keys/certs (`*.pem`, `*.key`, `*.crt`, `*.p12`), local config files (`connections.toml`, `settings.toml`), DBeaver workspace files (`data-sources.json`, `credentials-config.json`), and local DB/dump files.
   - Tests and docs use `localhost` or RFC 2606 domains (`example.com`) and synthetic fixtures only; CI will enforce `gitleaks` secret scanning and GitHub Secret Scanning.
   - See [SECURITY.md](../SECURITY.md) for private vulnerability disclosure and [CONTRIBUTING.md](../CONTRIBUTING.md) for contributor rules.
