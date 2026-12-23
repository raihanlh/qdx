# Security & Privacy Policy

`qdx` is designed from the ground up to keep your database credentials, queries, and data strictly local and never leak sensitive information.

## Runtime Security & Privacy Guarantees

1. **100% Local-First, Zero Telemetry:**
   - `qdx` sends **zero** analytics, telemetry, crash reports, update pings, or license checks.
   - The only network connections `qdx` makes are the explicit database connections you configure (and optional localhost/TLS MCP bindings you enable).

2. **OS Keychain-Only Credential Storage:**
   - Database passwords, SSH key passphrases, and the MCP access token are stored exclusively in your OS Keychain (`keyring` crate) — `qdx` never writes them to its own plaintext TOML/JSON config files.
   - Local profile metadata (`~/.config/qdx/connections.toml`) and settings (`settings.toml`) use restrictive permissions (`0700` directory, `0600` files) and contain zero secrets.
   - **Documented exception — opt-in MCP HTTP client installs.** `stdio` is the default, keyless MCP transport: `qdx mcp install <client>` (and the **Settings → MCP** buttons while the HTTP server is off) writes only the `qdx mcp` command and no token. Opting into `qdx mcp install <client> --transport http` (or installing from **Settings → MCP** while the HTTP server is enabled) embeds a `0600` plaintext copy of the active MCP bearer token (`Authorization: Bearer …`) in the third-party client configuration file — e.g. `~/.claude.json`, `~/.cursor/mcp.json`, `~/.codex/config.toml`. Anyone holding that copy gains the MCP tool surface (read access to every enabled profile) wherever they can reach the daemon, and `qdx` neither rotates the token on restart nor revokes it when the entry is removed. Never commit these files to dotfiles repositories or sync them publicly, and prefer `stdio` unless an HTTP client is required.

3. **In-Memory Secret Protection & Redaction:**
   - Secrets are wrapped with `secrecy::SecretString` / `zeroize` in memory so they are wiped on drop and cannot leak into `Debug` or `Display` formatting.
   - Connection URIs are normalized through a `RedactedUri` wrapper that masks `user:password@` before entering `tracing` logs, CLI error messages, or UI status bars.
   - DBeaver migration (`qdx connections import dbeaver`) decrypts `credentials-config.json` strictly in memory, writes each secret directly into the OS Keychain, and immediately zeroes the buffer.

4. **Safe-Tools-Only MCP Boundary:**
   - The local HTTP MCP daemon binds strictly to `127.0.0.1` by default (remote TLS access is opt-in and off by default) and authenticates with a Keychain-stored, auto-generated token (`QDX_MCP_ACCESS_TOKEN` env fallback).
   - MCP **never** receives credentials, raw URIs, Keychain items, or host-filesystem write tools, and **never** executes mutating or destructive queries (`draft_query` creates a user-reviewable draft only).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Private Security Advisories** on the repository (`Security` -> `Advisories` -> `Report a vulnerability`). Include reproduction steps, affected crate/version, and potential impact. We will acknowledge receipt promptly and coordinate a fix before public disclosure.
