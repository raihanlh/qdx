# Rowkit

**Rowkit** is a fast, lightweight, universal database connector built in **Rust** and **GPUI**, usable as a native desktop app, a scriptable **CLI**, and a ready-to-use **MCP server**.

> **Status:** Design phase — architecture, UI/UX, CLI, and MCP contracts are documented in [docs/DESIGN.md](docs/DESIGN.md) before end-to-end implementation begins.

## Goals

- **Instant & Native:** GPU-accelerated desktop UI via GPUI (`gpui` + `gpui-component`) with 120fps virtualized data grids and sub-50ms startup.
- **One Binary, Three Surfaces:**
  - `rowkit` — Native desktop workbench
  - `rowkit <cmd>` — Fast CLI (`connections`, `schema`, `query`, `export`)
  - `rowkit mcp` — Model Context Protocol server (`rmcp`) for AI agents
- **Driver-Extensible Core:** Built around a unified `DatabaseDriver` trait, starting with **PostgreSQL** and **MongoDB**, designed to support SQLite, MySQL, Redis, and ClickHouse cleanly.
- **Safe by Default:** Read-only connection modes, bounded agent queries, OS keychain credential storage, and staged inline edits before applying mutations.

## Architecture & Design

See [docs/DESIGN.md](docs/DESIGN.md) for the full workspace layout, GPUI UI design, CLI spec, MCP tools/resources contract, and build phases.
