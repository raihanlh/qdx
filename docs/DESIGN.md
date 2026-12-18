# qdx — Architecture & Design

`qdx` is a fast, lightweight, universal database connector built in **Rust** and **GPUI**, exposing one core engine across three first-class surfaces: a native **Desktop Workbench**, a **CLI**, and an **MCP Server**.

Initial drivers target **PostgreSQL** and **MongoDB**, with an extensible trait boundary for adding SQLite, MySQL, Redis, or ClickHouse later.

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

    Bin --> UI
    Bin --> CLI
    Bin --> MCP
    UI --> Core
    CLI --> Core
    MCP --> Core
    Core --> PG
    Core --> Mongo
```

### Crate Responsibilities

| Crate | Purpose | Key Dependencies |
| --- | --- | --- |
| `crates/qdx-core` | Core abstractions & state: `DatabaseDriver` async trait, `DriverCapabilities` flags (`SQL`, `DOCUMENT`, `EXPLAIN`, `TRANSACTIONS`, `SCHEMA_STRICT`), unified `SchemaTree` (`Namespace` -> `Container` -> `Field`/`Index`), `QueryResult` (`Tabular` \| `Documents` \| `Mutation`), normalized `DataValue` enum, TOML connection profiles, OS keychain credential storage, and read-only safety policy. | `tokio`, `serde`, `toml`, `keyring`, `thiserror` |
| `crates/qdx-pg` | PostgreSQL driver: connection pooling, TLS, `pg_catalog` / `information_schema` introspection, typed column decoding, `EXPLAIN (ANALYZE, FORMAT JSON)`, and `SET TRANSACTION READ ONLY` enforcement. | `tokio-postgres`, `deadpool-postgres`, `rustls` |
| `crates/qdx-mongo` | MongoDB driver: SRV/TLS URI connections, database/collection/index introspection, `find` and `aggregate` execution, schema sampling for tabular view + native BSON/JSON document view, and read-only operation allowlisting. | `mongodb`, `bson`, `futures` |
| `crates/qdx-ui` | Native desktop UI built with GPUI and `gpui-component`. Uses a clean Tokio async runtime bridge so network/DB I/O stays off GPUI's foreground render thread. | `gpui`, `gpui-component` |
| `crates/qdx-cli` | Scriptable CLI (`connections`, `schema`, `query`, `export`) with `--format table\|json\|jsonl\|csv`, stdin query piping, and predictable exit codes. | `clap` (v4), `comfy-table`, `csv` |
| `crates/qdx-mcp` | Official Rust MCP SDK server over `stdio` (and optional Streamable HTTP). **Read-only by default** (`--allow-write` explicit opt-in), with bounded row caps and query timeouts. | `rmcp`, `rmcp-macros`, `schemars` |
| `crates/qdx` | Root binary router: `qdx` launches GPUI; `qdx <subcommand>` runs CLI; `qdx mcp` starts the MCP server. | — |

---

## 3. Simple & Modern UI/UX Design (GPUI)

Inspired by **Zed**, **Linear**, and **TablePlus** — calm surfaces, crisp typography, clear status indicators, and zero DBeaver-style toolbar clutter.

### 3-Zone Desktop Layout & Resizable Panels

All workspace panes are built with `gpui-component` `h_resizable` / `v_resizable` split containers with smooth drag handles (double-click any handle to reset to its default size; custom sizes persist locally per workspace):

1. **Left Sidebar (`240px` default, resizable `180px–420px`, collapsible)**
   - **Connection Header + `+` Button:** Header row with `Connection` label and a right-aligned **`+`** button (also accessible via `⌘K` -> `New Connection`). Opens a lightweight **New Connection** sheet with a **searchable Driver Selector dropdown** displaying each database's **official SVG logo** and category (`PostgreSQL` & `MongoDB` active in v0.1, plus extensible `DatabaseDriver` slots for `SQLite`, `MySQL`, `MariaDB`, `Redis`, `ClickHouse`, and `DuckDB`), URI paste or individual fields, environment tag (`local` / `staging` / `prod` — `prod` auto-enables Read-Only), **Test Connection**, and OS keychain secret storage.
   - **Connection Switcher Pill:** Displays active connection name, official driver logo & version label, environment dot (`green` local, `amber` staging, `red` prod), and an instant **Read-Only Lock** toggle.
   - **Quick Filter Input:** Filters schemas, tables, views, or collections live as you type.
   - **Unified Schema Tree:**
     - *PostgreSQL:* Schemas (`public`, `analytics`) -> Tables, Views, Materialized Views.
     - *MongoDB:* Databases -> Collections (with estimated doc count badge).

2. **Main Workbench**
   - **Unified Tab Strip:** Minimal horizontal tabs mixing **Object Browse Tabs** (`⊞` / `{}`) and **Query Tabs** (`>_`), with a **`+`** button on the strip (`⌘T`) to open a new query tab and an **Open in Query ↗** handoff from any browse tab.
   - **Object Browse Mode:** Single-line inline filter (`status = 'active' ORDER BY created_at DESC` for PG, or `{ "event": "checkout" }` for MongoDB) + expandable scratchpad (`150px` default, vertically resizable `96px–420px`) + `Table` / `JSON` toggle.
   - **Multi-Table Query Panel (SQL JOINs / CTEs & MongoDB `$lookup`):**
     - *Action Toolbar:* Connection/schema badge, quick templates (multi-table `JOIN`, `CTE`, multi-statement scripts, Mongo `$lookup` aggregation pipelines), **Format**, **Explain**, and **Run (`⌘↵` / Run Selection)**.
     - *Smart Editor (`210px` default, vertically resizable `110px–460px` via `v_resizable`):* Synced line-number gutter, **FK-aware Join / `$lookup` Hint Bar** (introspected from `pg_catalog` foreign keys or Mongo collections — click a chip to insert a `JOIN` or `$lookup` stage), and an auto-detected **Named Parameters Strip** (`:param` pills for tweaking filters without editing code).
     - *Multi-Result & Plan Sub-Tabs:* Supports multiple result sets from multi-statement scripts (`Result 1`, `Result 2`), a structured **Explain Plan** tree (`EXPLAIN FORMAT JSON` / Mongo `.explain()`), and per-tab **History** with one-click restore, plus in-result search and CSV/JSON export.
   - **Data Viewport:**
     - **Virtualized 120fps Data Grid:** Typed column headers, subtle alternating or hairline row dividers, sticky primary key column, keyboard cell navigation.
     - **Document / Tree Toggle (MongoDB & JSONB):** Instant switch between inferred **Table View** and formatted **JSON/Document View**.
   - **Single-Line Status Bar:** Connection & environment, query duration (`14 ms`), returned/total rows, pagination controls, and read-only indicator.

3. **Right Inspector Drawer (`320px` default, resizable `240px–520px`, toggleable)**
   - Inspects the selected row or full JSON/BSON document cleanly without horizontal table scrolling.
   - Shows column/field metadata (data type, nullability, indexes, foreign keys) and supports cell-level editing when unlocked.

4. **Command Palette (`⌘K`) & Staged Edit Bar**
   - **`⌘K` Palette:** Jump to any table/collection, create a **New Connection**, switch connections, toggle read-only mode, run saved queries, or **Copy MCP Server Config** for Claude/Cursor/Antigravity.
   - **Staged Edit Bar:** Inline edits accumulate locally in a compact floating pill (`2 staged edits · Preview SQL · Discard · Apply`) instead of mutating live data immediately.

---

## 4. CLI Design

The CLI shares the same TOML profiles and keychain credentials as the GUI:

```bash
# Manage connection profiles (secrets stored in OS keychain, never plaintext TOML)
qdx connections add prod-pg --driver postgres --uri "postgres://readonly@db.internal:5432/app" --read-only --env prod
qdx connections add local-mongo --driver mongo --uri "mongodb://localhost:27017/events" --env local
qdx connections list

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
```

Exit codes: `0` success, `1` query/runtime error, `2` usage/config error, `3` blocked by read-only policy.

---

## 5. MCP Server Design (`qdx mcp`)

`qdx mcp` exposes database context safely to AI coding agents via `rmcp` over `stdio` (default) or Streamable HTTP.

### Tools

| Tool | Description | Safety / Guardrails |
| --- | --- | --- |
| `list_connections` | Lists configured profile names, driver types, env tags, and read-only flags. | Never returns passwords, tokens, or raw connection URIs. |
| `list_schemas` | Lists databases/schemas and their tables, views, or collections. | Metadata only. |
| `describe_object` | Returns columns, types, primary/foreign keys, and indexes (PG) or sampled schema + indexes (Mongo). | Bounded sample size for schemaless collections. |
| `run_query` | Executes a SQL query (PG) or read-only `find`/`aggregate` (Mongo). | **Read-only by default**; enforces row limit (default 100, max 1000) and timeout (default 10s). Write statements require `--allow-write` and a non-read-only profile. |
| `explain_query` | Returns execution plan (`EXPLAIN FORMAT JSON` for PG, `.explain()` for Mongo). | Safe plan inspection (`ANALYZE` disabled unless explicitly requested on read-only tx). |
| `sample_rows` | Quickly fetches N sample rows/documents from a target table or collection. | Hard-capped at 50 rows. |

### Resources

- `qdx://connections` — JSON summary of available profiles (sanitized).
- `qdx://schema/{connection}/{object}` — Cached or live DDL/schema summary for an object.

### Client Integration Example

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

1. **Phase 1 — Core + Drivers + CLI:** Workspace setup, `qdx-core` traits & keychain profile store, `qdx-pg`, `qdx-mongo`, and `qdx-cli` with integration tests against Postgres & Mongo.
2. **Phase 2 — MCP Server:** `qdx-mcp` using `rmcp`, read-only policy enforcement, tool/resource schemas, and inspector verification.
3. **Phase 3 — GPUI Desktop App:** `qdx-ui` with Tokio bridge, 3-zone workbench, virtualized table + document JSON viewer, inspector drawer, `⌘K` palette, and staged edits.
4. **Phase 4 — Polish & More Drivers:** SSH tunneling, saved query snippets, import/export flows, and additional drivers (SQLite, MySQL, Redis).
