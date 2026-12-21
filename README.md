# qdx

**qdx** is a fast, lightweight, universal database connector built in **Rust** and **GPUI**, usable as a native desktop app, a scriptable **CLI**, and a safe-tools-only **MCP server**.

## Surfaces

- `qdx` — Native GPU-accelerated desktop workbench (`gpui-kit` + `gpui-component`), featuring 3-zone resizable panels, SQL/MongoDB query editor with FK/`$lookup` hints & named `:params`, live query risk badges + `AlertDialog` confirmation, MCP Draft (`✦`) review tabs, DBeaver workspace import, Remote Access federation (`Settings → Remote Access`), and Settings (`⌘,`).
- `qdx <cmd>` — Scriptable CLI (`connections`, `schema`, `query`, `export`, `draft`, `serve`, `api-keys`, `remotes`) with `--format table|json|jsonl|csv`, stdin piping, and deterministic exit codes (`0`/`1`/`2`/`3`).
- `qdx serve` — Remote HTTP/HTTPS API server exposing local (or headless YAML-defined) connections to other `qdx` instances via scoped API keys (auto-discovered as `<remote>/<connection>`, optional per-key write access & connection allowlists).
- `qdx mcp` — Local Model Context Protocol server (`rmcp`, `stdio` by default or Streamable HTTP on `127.0.0.1:28430` with auto port fallback, OS Keychain bearer token, and opt-in `--tls`). Structurally safe-tools-only: exposes 15 read/introspection/explain/export/`draft_query` tools and 3 resources (`qdx://connections`, `qdx://schema/{connection}/{object}`, `qdx://drafts`).

## Security & Local Credentials

- Connection metadata (`name`, `driver`, `env`, `readonly`, `host`, `port`, `database`, `username`, `tls_mode`) and non-secret preferences live locally in `connections.toml` and `settings.toml` (`0o600` permissions inside `0o700` config directories on Unix).
- Database passwords, URIs, and auto-generated MCP HTTP bearer tokens are stored **strictly in the OS keychain** (`keyring`, service `com.qdx.credentials`) and are never written to plaintext disk files, logs, CLI output, or MCP responses.
- Production profiles (`--env prod`) and all MCP executions enforce **readonly** guardrails; destructive queries and `prod` mutations require typed connection-name confirmation in the UI and CLI.

## Quick Start

```bash
# Build workspace (uses rust-toolchain.toml -> Rust 1.98.0)
cargo build --workspace

# Launch Desktop Workbench
cargo run -p qdx

# Add profiles via CLI (secrets go strictly to OS keychain)
cargo run -p qdx -- connections add local-pg --driver postgres --uri "postgres://postgres@localhost:5432/app" --env local
cargo run -p qdx -- connections add local-mongo --driver mongo --uri "mongodb://localhost:27017/events" --env local
cargo run -p qdx -- connections import dbeaver --dry-run
cargo run -p qdx -- connections list

# Inspect schema, run queries, and review MCP drafts
cargo run -p qdx -- schema local-pg
cargo run -p qdx -- query local-pg "SELECT id, email FROM users LIMIT 25" --format table
cargo run -p qdx -- draft list

# Start MCP Server (stdio) or install config for local coding agents
cargo run -p qdx -- mcp --connections local-pg,local-mongo
cargo run -p qdx -- mcp install claude-code

# Host: mint a scoped API key and serve connections to other qdx instances
cargo run -p qdx -- api-keys create --label "laptop" --connections local-pg --allow-write
cargo run -p qdx -- serve --bind 0.0.0.0:28431 --tls
# Or deploy headlessly with YAML (zero OS keychain dependency):
cargo run -p qdx -- serve init --output qdx-server.yaml
cargo run -p qdx -- serve --config docs/examples/qdx-server.yaml --check

# Client: register a remote qdx host and query auto-discovered connections
printf '%s' "$QDX_API_KEY" | cargo run -p qdx -- remotes add bastion --url https://db-bastion.internal:28431 --api-key-stdin
cargo run -p qdx -- connections list
cargo run -p qdx -- query bastion/local-pg "SELECT 1"

# Lightweight headless build (no desktop UI / gpui-kit) & Docker image (~52 MB, ~3-5 MiB RAM)
cargo build --release -p qdx --no-default-features
docker build -t qdx-headless:local .
docker compose -f docker/docker-compose.yml up -d --wait
```

## Architecture

See [docs/DESIGN.md](docs/DESIGN.md) for the workspace architecture, GPUI workbench layout, CLI contract, and MCP server specification.
