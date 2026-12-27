<p align="center">
  <img src="crates/qdx-ui/assets/app/qdx.png" alt="qdx icon" width="112" />
</p>

<h1 align="center">qdx</h1>

<p align="center">
  <strong>A fast, lightweight, local-first universal database connector built in Rust and GPUI.</strong><br />
  Native desktop workbench &bull; Scriptable CLI &bull; Safe-tools-only MCP server &bull; Headless remote API
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-1.98-orange?logo=rust&logoColor=white" alt="Rust 1.98" />
  <img src="https://img.shields.io/badge/databases-8_engines-2563eb" alt="8 database engines" />
  <img src="https://img.shields.io/badge/MCP-safe_tools_only-16a34a" alt="MCP safe tools only" />
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License" />
</p>

<p align="center">
  <a href="#supported-databases">Databases</a> &bull;
  <a href="#surfaces">Surfaces</a> &bull;
  <a href="#security--privacy">Security</a> &bull;
  <a href="#quick-start">Quick Start</a> &bull;
  <a href="#documentation">Docs</a>
</p>

---

## Supported Databases

| Engine | `--driver` | Category | Highlights |
| --- | --- | --- | --- |
| **PostgreSQL** | `postgres` | SQL | Pooled connections, `SET LOCAL statement_timeout`, cancel & evict on timeout, `EXPLAIN (FORMAT JSON)` |
| **MongoDB** | `mongo` | Document | `maxTimeMS` enforcement, readonly & cross-DB pipeline guards (`$out`, `$merge`, `$lookup`, `$bulkWrite`) |
| **Redis** *(+ Valkey / Dragonfly)* | `redis` | Key-Value | Preflighted bounded reads (`STRLEN` / `MEMORY USAGE`), `KEYS`/`DUMP` blocked, reply depth cap |
| **SQLite** | `sqlite` | Embedded SQL | Bundled `libsqlite3`, `SQLITE_LIMIT_ATTACHED = 0`, heap/cell bounds, `EXPLAIN QUERY PLAN` |
| **ClickHouse** | `clickhouse` | OLAP SQL | Local-engine allow-list, external function & `INFILE`/`OUTFILE` refusals, `EXPLAIN` |
| **MySQL** | `mysql` | SQL | Rustls TLS (`Prefer` fallback only on missing server SSL flag), bounded `EXPLAIN` outline parser |
| **MariaDB** | `mariadb` | SQL | Same hardening and dialect-aware policy checks as MySQL |
| **DuckDB** | `duckdb` | Embedded OLAP | `enable_external_access = false`, locked config, memory/thread caps, `EXPLAIN (FORMAT JSON)` |

## Surfaces

- **Desktop Workbench (`qdx`)** — Native GPU-accelerated UI (`gpui-kit` + `gpui-component`) with 3-zone resizable panels, SQL/MongoDB editor with FK/`$lookup` hints & named `:params`, live query risk badges with typed confirmation dialogs, MCP Draft (`✦`) review tabs, DBeaver workspace import, Remote Access federation, and Settings (`⌘,`).
- **Scriptable CLI (`qdx <cmd>`)** — `connections`, `schema`, `query`, `export`, `draft`, `serve`, `api-keys`, and `remotes` with `--format table|json|jsonl|csv`, stdin piping, and deterministic exit codes (`0`/`1`/`2`/`3`).
- **Remote API (`qdx serve`)** — Lightweight HTTP/HTTPS server exposing local or headless YAML-defined connections via scoped API keys (`<remote>/<connection>`), pre-verify auth throttling, IPv4 / IPv6 `/64` connection caps, and self-signed SAN certificates.
- **MCP Server (`qdx mcp`)** — Local Model Context Protocol server (`rmcp`). Keyless `stdio` by default (or opt-in Streamable HTTP on `127.0.0.1:28430` with Keychain bearer token and `--tls`). Exposes **17 read/introspection/explain/export/diagnostics/`draft_query` tools** and **3 resources** (`qdx://connections`, `qdx://schema/{connection}/{object}`, `qdx://drafts`).

## Security & Privacy

- **Zero telemetry, 100% local-first.** No analytics, crash reports, update pings, or license checks leave your machine.
- **OS Keychain-only secrets.** Passwords, URIs, and the MCP HTTP bearer token live strictly in your OS Keychain (`com.qdx.credentials`), never in `connections.toml` or `settings.toml` (`0700` dirs / `0600` files). *Opt-in exception:* `qdx mcp install <client> --transport http` writes a `0600` copy of the bearer token into the third-party client config — prefer the default keyless `stdio` transport and never commit client config files.
- **In-memory hygiene.** Secrets use `SecretString` / `zeroize` and URIs are redacted before entering logs, CLI output, or UI status bars.
- **Defense in depth.** Multi-dialect SQL AST validation & round-trip re-parsing, MongoDB/Redis structural bounds, cross-driver database confinement (`show_all_databases = false`), and typed confirmation for destructive or `prod` mutations.
- **Hardened across 13 iterative security audits.** See [SECURITY.md](SECURITY.md) and [docs/SECURITY_LESSONS.md](docs/SECURITY_LESSONS.md).

## Quick Start

### Build from source

Uses [rust-toolchain.toml](rust-toolchain.toml) (`Rust 1.98.0`):

```bash
# Full workspace (desktop UI + CLI + MCP + remote API)
cargo build --workspace

# Lightweight headless build (no desktop UI / gpui-kit)
cargo build --release -p qdx --no-default-features

# Launch the desktop workbench
cargo run -p qdx
```

### CLI & Profiles

```bash
# Add connections (secrets go strictly to the OS Keychain;
# new profiles default to `require` TLS, or `verify-full` for `--env prod`)
cargo run -p qdx -- connections add local-pg    --driver postgres --uri "postgres://postgres@localhost:5432/app" --env local --tls prefer
cargo run -p qdx -- connections add local-mongo --driver mongo    --uri "mongodb://localhost:27017/events"        --env local --tls prefer
cargo run -p qdx -- connections import dbeaver --dry-run
cargo run -p qdx -- connections list

# Inspect schemas, run queries, and review MCP drafts
cargo run -p qdx -- schema local-pg
cargo run -p qdx -- query local-pg "SELECT id, email FROM users LIMIT 25" --format table
cargo run -p qdx -- draft list
```

### MCP Server

```bash
# Start MCP over keyless stdio (default)
cargo run -p qdx -- mcp --connections local-pg,local-mongo

# Register with a local coding agent (keyless stdio by default)
cargo run -p qdx -- mcp install claude-code
```

### Remote API & Docker

```bash
# Host: create a scoped API key and serve over TLS
cargo run -p qdx -- api-keys create --label "laptop" --connections local-pg --allow-write
cargo run -p qdx -- serve --bind 0.0.0.0:28431 --tls

# Headless YAML config (no OS Keychain required)
cargo run -p qdx -- serve init --output qdx-server.yaml
cargo run -p qdx -- serve --config docs/examples/qdx-server.yaml --check

# Client: register a remote host and query it like a local profile
printf '%s' "$QDX_API_KEY" | cargo run -p qdx -- remotes add bastion --url https://db-bastion.internal:28431 --api-key-stdin
cargo run -p qdx -- query bastion/local-pg "SELECT 1"

# Container image (~52 MB, ~3-5 MiB RAM)
docker build -t qdx-headless:local .
docker compose -f docker/docker-compose.yml up -d --wait
```

## Documentation

- [docs/DESIGN.md](docs/DESIGN.md) — workspace architecture, GPUI workbench design, CLI contract, and MCP specification
- [SECURITY.md](SECURITY.md) — runtime security guarantees and vulnerability reporting policy
- [docs/SECURITY_LESSONS.md](docs/SECURITY_LESSONS.md) — recurring vulnerability classes and invariants from Security Audit Runs 1–5
- [AGENTS.md](AGENTS.md) — mandatory security invariants and toolchain guardrails for contributors and AI agents
- [CONTRIBUTING.md](CONTRIBUTING.md) — quality bar and zero-secrets contribution rules

See also [`qdx-blood`](https://github.com/raihanlh/qdx-blood) — a Blood (`0.0.21`) rewrite of `qdx`.

## License

Licensed under the [MIT License](LICENSE) &copy; 2026 Raihan Luthfi Haryawan.
