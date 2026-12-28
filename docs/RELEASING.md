# Releasing `qdx`

`qdx` uses workspace SemVer versioning in `Cargo.toml`, automated release PRs via `release-please`, cross-platform GitHub Releases with Ed25519-signed manifests, and an offline-safe self-updater (`qdx update` and **Settings → About → Software Updates**).

## 1. One-Time Setup: Ed25519 Release Signing Key

Generate the signing keypair locally (private key stays offline; **never commit it**):

```bash
./scripts/generate-release-key.sh ./qdx-release-signing.pem
```

Configure GitHub repository settings (**Settings → Secrets and variables → Actions**):

- **Secret** `QDX_RELEASE_SIGNING_KEY`: full PEM contents of `qdx-release-signing.pem`.
- **Variable** `QDX_RELEASE_PUBKEY_HEX`: the 64-character hex public key printed by the script.
- *(Optional)* Set `DEFAULT_RELEASE_PUBKEY_HEX` in `crates/qdx-core/src/updater.rs` so local/source builds also recognize official releases without passing `QDX_RELEASE_PUBKEY_HEX`.

## 2. Cutting a Release

### Option A — Automated (`release-please`)

1. Use Conventional Commits on `main` (`feat:`, `fix:`, `feat!:`).
2. `.github/workflows/release-please.yml` opens/updates a Release PR bumping `Cargo.toml`, `.release-please-manifest.json`, and `CHANGELOG.md`.
3. Merging the Release PR creates the `vX.Y.Z` tag and triggers `.github/workflows/release.yml`.

### Option B — Manual

```bash
./scripts/bump-version.sh 0.2.0
git add Cargo.toml Cargo.lock .release-please-manifest.json
git commit -m "chore(release): v0.2.0"
git tag -s v0.2.0 -m "qdx v0.2.0"
git push origin main --tags
```

The release workflow validates that the tag matches `[workspace.package].version`, builds all desktop/headless archives and multi-arch Docker images (`ghcr.io/<owner>/qdx`), generates `SHA256SUMS.txt` + `manifest.json` + `manifest.json.sig`, attaches SLSA provenance, and publishes the GitHub Release.

## 3. Enabling Apple Developer ID Signing Later

Until Apple credentials are configured, macOS release binaries are signed ad-hoc (`codesign --force --sign - --identifier com.qdx.app`). That works cleanly with `scripts/install.sh` and `qdx update` (no Gatekeeper quarantine), though Keychain ACLs will re-prompt once per upgrade.

To enable Developer ID signing and notarization later—with **zero Rust or workflow edits**—add these GitHub Actions secrets:

- `APPLE_CERT_P12` (base64-encoded Developer ID Application `.p12`)
- `APPLE_CERT_PASSWORD`
- `APPLE_SIGNING_IDENTITY` (e.g. `Developer ID Application: Your Name (TEAMID)`)
- `APPLE_NOTARY_KEY_BASE64` (base64-encoded App Store Connect `.p8` key)
- `APPLE_NOTARY_KEY_ID`
- `APPLE_NOTARY_ISSUER_ID`

Existing users will see **one** Keychain prompt on the first Developer ID upgrade; every subsequent update preserves Keychain ACLs silently.

## 4. Installing & Updating

- **macOS / Linux**:
  ```bash
  curl -fsSL https://raw.githubusercontent.com/raihanlh/qdx/main/scripts/install.sh | bash
  ```
- **Windows (PowerShell)**:
  ```powershell
  irm https://raw.githubusercontent.com/raihanlh/qdx/main/scripts/install.ps1 | iex
  ```
- **CLI self-update**:
  ```bash
  qdx update --check
  qdx update
  ```
- **Desktop**: open **Settings → About → Software Updates** (or `⌘K` → *Check for Updates…*).
