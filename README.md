<p align="center">
  <img src="crates/qdx-ui/assets/app/qdx.png" alt="qdx icon" width="112" />
</p>

<h1 align="center">qdx</h1>

<p align="center">
  <strong>A fast, lightweight, local-first universal database connector built in Rust and GPUI.</strong><br />
  Native desktop workbench &bull; Scriptable CLI &bull; Safe-tools-only MCP server &bull; Remote HTTP/HTTPS API
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-1.98-orange?logo=rust&logoColor=white" alt="Rust 1.98" />
  <img src="https://img.shields.io/badge/databases-8_engines-2563eb" alt="8 database engines" />
  <img src="https://img.shields.io/badge/MCP-17_safe_tools-16a34a" alt="17 safe MCP tools" />
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License" />
</p>

<p align="center">
  <a href="#desktop-workbench">Workbench</a> &bull;
  <a href="#supported-databases">Databases</a> &bull;
  <a href="#surfaces">Surfaces</a> &bull;
  <a href="#security--privacy">Security</a> &bull;
  <a href="#quick-start">Quick Start</a> &bull;
  <a href="#architecture">Architecture</a> &bull;
  <a href="#documentation">Docs</a>
</p>

---

## Desktop Workbench

Native GPU-accelerated 3-zone workbench (`gpui-kit` + `gpui-component`) featuring a connection switcher & schema tree sidebar, SQL/MongoDB query editor with FK/`$lookup` hints & named `:params`, typed results & document views, live risk badges with confirmation dialogs, MCP Draft (`✦`) review tabs, DBeaver workspace import, Remote Access federation, and Settings.

| Shortcut | Action |
| --- | --- |
| `⌘K` / `Ctrl+K` | Command palette (actions, connections, tables/collections, drafts) |
| `⌘,` / `Ctrl+,` | Settings (General, Editor, Table, Security, MCP `:28430`, Remote API `:28431`, About) |
| `⇧⌘N` | New connection (`prod` automatically enables readonly) |
| `⌘T` | New query tab |
| `⌘↩` / `Ctrl+Enter` | Run active query |
| `⌘⇧E` | Explain query plan |
| `⌘S` / `Ctrl+S` | Save query |

## Supported Databases

Every driver is validated by `qdx-core` policy checks **before** execution and enforces session/driver-level guardrails.

| Engine (`--driver` aliases) | Crate | Category | Connection & Hardening | Explain Plan |
| --- | --- | --- | --- | --- |
| **PostgreSQL** (`postgres`, `postgresql`, `pg`) | `qdx-pg` | SQL | Pooled (`deadpool-postgres`), `SET LOCAL statement_timeout`, cancel & evict on timeout | `EXPLAIN (FORMAT JSON)`, estimated or analyzed |
| **MongoDB** (`mongo`, `mongodb`) | `qdx-mongo` | Document | `maxTimeMS` enforcement, readonly & cross-DB pipeline guards (`$out`, `$merge`, `$lookup`, `$bulkWrite`) | `explain` (`queryPlanner` / `executionStats`) |
| **Redis** (`redis`, `valkey`, `dragonfly`) | `qdx-redis` | Key-Value | Preflighted bounded reads (`STRLEN` / `MEMORY USAGE`), `KEYS`/`DUMP` refused, reply depth cap | Refused (`InvalidInput`) |
| **SQLite** (`sqlite`, `sqlite3`) | `qdx-sqlite` | Embedded SQL | Bundled `libsqlite3`, `SQLITE_LIMIT_ATTACHED = 0`, heap/length/column bounds | `EXPLAIN QUERY PLAN` (`--analyze` refused) |
| **ClickHouse** (`clickhouse`, `ch`) | `qdx-clickhouse` | OLAP SQL | Local-engine allow-list, external function & `INFILE`/`OUTFILE` refusals | `EXPLAIN json = 1` / `EXPLAIN ANALYZE` |
| **MySQL** (`mysql`) | `qdx-mysql` | SQL | Rustls TLS (`Prefer` fallback only on missing server SSL flag), bounded `EXPLAIN` outline parser | `EXPLAIN FORMAT=JSON` / `EXPLAIN ANALYZE` |
| **MariaDB** (`mariadb`, `maria`) | `qdx-mysql` | SQL | Same hardening and dialect-aware policy checks as MySQL | Tabular `EXPLAIN` / `ANALYZE` |
| **DuckDB** (`duckdb`, `duck`) | `qdx-duckdb` | Embedded OLAP | `enable_external_access = false`, locked config, memory/thread/temp caps | `EXPLAIN (FORMAT JSON)`, estimated or analyzed |

## Surfaces

- **Desktop Workbench (`qdx`)** — 3-zone resizable panels (sidebar, editor/results, inspector) with dark/light themes, staged edits, and modal sheets.
- **Scriptable CLI (`qdx <cmd>`)** — `connections`, `schema`, `query`, `export`, `draft`, `serve`, `api-keys`, and `remotes` with `--format table|json|jsonl|csv`, stdin piping, and deterministic exit codes (`0`/`1`/`2`/`3`).
- **Remote API (`qdx serve`)** — Lightweight HTTP/HTTPS server exposing local or headless YAML-defined connections via scoped API keys (`<remote>/<connection>`), pre-verify auth throttling, IPv4 / IPv6 `/64` / NAT64 peer bucketing, and self-signed SAN certificates.
- **MCP Server (`qdx mcp`)** — Local Model Context Protocol server (`rmcp`). Keyless `stdio` by default (or opt-in Streamable HTTP on `127.0.0.1:28430` with Keychain bearer token and `--tls`). Exposes **17 read/introspection/explain/export/diagnostics/`draft_query` tools** and **3 resources** (`qdx://connections`, `qdx://schema/{connection}/{object}`, `qdx://drafts`).

## Security & Privacy

- **Zero telemetry, 100% local-first.** No analytics, crash reports, update pings, or license checks leave your machine.
- **OS Keychain-only secrets.** Passwords, URIs, and the MCP HTTP bearer token live strictly in your OS Keychain (`com.qdx.credentials`), never in `connections.toml` or `settings.toml` (`0700` dirs / `0600` files). *Opt-in exception:* `qdx mcp install <client> --transport http` writes a `0600` copy of the bearer token into the third-party client config — prefer the default keyless `stdio` transport and never commit client config files.
- **In-memory hygiene.** Secrets are wrapped in `SecretString` (`zeroize` on drop) and URIs pass through `RedactedUri` before entering logs, CLI output, or UI status bars.
- **SQL, MongoDB, Redis & confinement guards.** Round-trip SQL AST re-parsing, backslash-quote differential & dollar-quote checks, every-policy host-escape refusals (PG `COPY`/FDW/`dblink`/host-file functions, ClickHouse `CLICKHOUSE_ALLOWED_ENGINES`, MySQL `INTO OUTFILE`/`DUMPFILE`, SQLite `ATTACH`/`DETACH`/`VACUUM INTO`, DuckDB `INSTALL`/`LOAD`/`ATTACH`/`COPY`/`read_*`), MongoDB cross-DB pipeline blocks, Redis `MEMORY USAGE`/`STRLEN` preflights, and fail-closed cross-driver database confinement (`show_all_databases = false`).
- **Hardened across 13 iterative security audits.** See [SECURITY.md](SECURITY.md) and [docs/SECURITY_LESSONS.md](docs/SECURITY_LESSONS.md).

## Quick Start

### Build & run

Uses [rust-toolchain.toml](rust-toolchain.toml) (`Rust 1.98.0`):

```bash
# Build full workspace (desktop UI + CLI + MCP + remote API)
cargo build --workspace

# Lightweight headless build (no desktop UI / gpui-kit)
cargo build --release -p qdx --no-default-features

# Launch the desktop workbench
cargo run -p qdx

# Container image (~52 MB, ~3-5 MiB RAM)
docker build -t qdx-headless:local .
docker compose -f docker/docker-compose.yml up -d --wait
```

### CLI & profiles

```bash
# Add connections (secrets go strictly to the OS Keychain;
# new profiles default to `require` TLS, or `verify-full` for `--env prod`)
cargo run -p qdx -- connections add local-pg    --driver postgres --uri-stdin   # postgres://user:pw@localhost:5432/app
cargo run -p qdx -- connections add local-mongo --driver mongo    --uri-stdin   # mongodb://user:pw@localhost:27017/events
cargo run -p qdx -- connections add local-redis --driver redis    --uri-stdin   # redis://localhost:6379/0
cargo run -p qdx -- connections add scratch     --driver sqlite   --uri "sqlite://:memory:"
cargo run -p qdx -- connections add events      --driver ch       --uri-stdin   # clickhouse://user:pw@localhost:8123/analytics
cargo run -p qdx -- connections add shop-mysql  --driver mysql    --uri-stdin   # mysql://user:pw@localhost:3306/shop
cargo run -p qdx -- connections add shop-maria  --driver mariadb  --uri-stdin   # mariadb://user:pw@localhost:3306/shop
cargo run -p qdx -- connections add analytics   --driver duckdb   --uri "duckdb:///abs/path/db.duckdb"
cargo run -p qdx -- connections import dbeaver --dry-run

# Inspect schemas, run queries, explain, export, and review MCP drafts
cargo run -p qdx -- connections list
cargo run -p qdx -- schema local-pg
cargo run -p qdx -- query local-pg "SELECT id, email FROM users LIMIT 25" --format table
cargo run -p qdx -- query local-pg --explain "SELECT * FROM users"
cargo run -p qdx -- export local-pg users --format csv --output users.csv
cargo run -p qdx -- draft list
```

### MCP server

```bash
# Keyless stdio (default — 17 safe tools)
cargo run -p qdx -- mcp --connections local-pg,local-mongo

# Streamable HTTP + TLS (guarded by Keychain bearer token)
cargo run -p qdx -- mcp --transport http --tls --bind 127.0.0.1:28430

# Register with a local coding agent (keyless stdio by default)
cargo run -p qdx -- mcp install claude-code
```

### Remote API

```bash
# Host: mint a scoped API key and serve over TLS
cargo run -p qdx -- api-keys create --label "laptop" --connections local-pg --allow-write
cargo run -p qdx -- serve --bind 0.0.0.0:28431 --tls

# Headless YAML config (no OS Keychain required)
cargo run -p qdx -- serve init --output qdx-server.yaml
cargo run -p qdx -- serve --config docs/examples/qdx-server.yaml --check
cargo run -p qdx -- serve healthcheck --url http://127.0.0.1:28431/healthz

# Client: register a remote host and query it like a local profile
printf '%s' "$QDX_API_KEY" | cargo run -p qdx -- remotes add bastion --url https://db-bastion.internal:28431 --api-key-stdin
cargo run -p qdx -- remotes import team.yaml
cargo run -p qdx -- remotes export --output shared.yaml
cargo run -p qdx -- query bastion/local-pg "SELECT 1"
```

## Architecture

Every surface talks to databases exclusively through `qdx-core`'s async `DatabaseDriver` trait and policy pipeline — never directly to driver internals.

```text
qdx query local-pg "SELECT * FROM users"
  └─ qdx-cli parses; qdx-core classifies & builds ExecutionPolicy
      └─ ConnectionManager resolves profile & secret from OS Keychain
          └─ DatabaseDriver (qdx-pg)
              └─ validate_sql_statements → SET LOCAL statement_timeout → run → bounded decode
```

| Layer | Crates | Role |
| --- | --- | --- |
| **Core** | `qdx-core` | Shared models, `DatabaseDriver` trait, `DriverCapabilities`, `ExecutionPolicy`, SQL/MongoDB/Redis validators, profiles, settings, vault, API keys, exports, DBeaver importer, drafts/history/activity |
| **Drivers** | `qdx-pg`, `qdx-mongo`, `qdx-redis`, `qdx-sqlite`, `qdx-clickhouse`, `qdx-mysql`, `qdx-duckdb` | Engine implementations with readonly/timeout/memory bounds |
| **Surfaces** | `qdx-cli`, `qdx-mcp`, `qdx-remote`, `qdx-ui` | CLI & formatters, safe-tools-only MCP server (17 tools, 3 resources), remote API server/client, GPUI desktop workbench |
| **Root** | `qdx` | Wires registries, OS Keychain, CLI/MCP/serve subcommands, and desktop binary (optional `--no-default-features` headless build) |

## Documentation

- [docs/DESIGN.md](docs/DESIGN.md) — workspace architecture, GPUI workbench design, CLI contract, and MCP specification
- [SECURITY.md](SECURITY.md) — runtime security guarantees and vulnerability reporting policy
- [docs/SECURITY_LESSONS.md](docs/SECURITY_LESSONS.md) — recurring vulnerability classes and invariants from Security Audit Runs 1–5
- [AGENTS.md](AGENTS.md) — mandatory security invariants and toolchain guardrails for contributors and AI agents
- [CONTRIBUTING.md](CONTRIBUTING.md) — quality bar and zero-secrets contribution rules

## License

Licensed under the [MIT License](LICENSE) &copy; 2026 Raihan Luthfi Haryawan.

See also [`qdx-blood`](https://github.com/raihanlh/qdx-blood) — a Blood (`0.0.21`) rewrite of `qdx`.
