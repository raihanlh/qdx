# Contributing to qdx

Thank you for helping build `qdx`! This project is open-source under the [MIT License](LICENSE) and welcomes contributions of bug fixes, UI polish, documentation, and new database drivers.

## Repository Quality Bar

- **Rust standards:** Format with `cargo fmt`, keep zero warnings under `cargo clippy --all-targets --all-features -- -D warnings`, and avoid `.unwrap()` / `.expect()` in production paths (use `thiserror` in libraries and `anyhow` in binaries).
- **GPUI UI (`qdx-ui`):** Follow `gpui-kit` conventions — depend solely on `gpui-kit`, use `cx.theme()` semantic tokens (no hardcoded colors), keep `render` declarative, and back interactive changes with `#[gpui_kit::test]` UI integration tests.
- **Adding a database driver:** Implement the async `DatabaseDriver` trait in a dedicated `crates/qdx-<driver>` crate, declare accurate `DriverCapabilities`, include an official SVG logo in `qdx-ui`, enforce `readonly` mode at the driver/session level, and add integration tests.

## Strict Zero-Secrets Contribution Rule

To keep the repository clean and prevent accidental credential leaks:

1. **Never commit real credentials or private infrastructure details** — no real database URIs, passwords, API tokens, `.env` files, private SSH/TLS keys (`.pem`, `.key`, `.crt`), DBeaver exports (`data-sources.json`, `credentials-config.json`), or production data dumps.
2. **Use safe placeholders in docs, examples, and screenshots:**
   - Use `localhost` / `127.0.0.1` or RFC 2606 domains (`example.com`, `db.example.com`) and synthetic sample rows only.
3. **Never log unredacted connection strings or secrets** — route all URIs through `RedactedUri` and keep secrets wrapped in `SecretString`.

## Security Guidelines for Contributors & AI Agents

Before modifying SQL/MongoDB policy checks, database drivers, credential/vault handling, the remote API, or MCP transports, read:

- [AGENTS.md](AGENTS.md) — mandatory security invariants and toolchain guardrails (automatically loaded by AI coding agents).
- [docs/SECURITY_LESSONS.md](docs/SECURITY_LESSONS.md) — recurring vulnerability classes and fixes from Security Audit Runs 1–5.
- [SECURITY.md](SECURITY.md) — runtime security guarantees and vulnerability reporting policy.
