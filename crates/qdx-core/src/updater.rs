use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{DateTime, Utc};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::api_keys::constant_time_eq;
use crate::error::{QdxError, Result};
use crate::profile::default_config_dir;
use crate::secret::write_private_file;

/// Compiled-in default Ed25519 public key (64 hex chars).
/// Empty until a release signing key is committed here or passed via
/// `QDX_RELEASE_PUBKEY_HEX` at build time.
pub const DEFAULT_RELEASE_PUBKEY_HEX: &str = "";

pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
pub const MAX_SIGNATURE_BYTES: usize = 512;
pub const MAX_ARTIFACT_BYTES: u64 = 150 * 1024 * 1024;
pub const DEFAULT_UPDATE_CHECK_TTL_SECS: i64 = 24 * 60 * 60;

pub const ALLOWED_RELEASE_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

/// Compile-time metadata identifying the running `qdx` binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildInfo {
    pub version: &'static str,
    pub target: &'static str,
    pub git_sha: &'static str,
    pub build_date: &'static str,
    pub flavor: &'static str,
    pub release_repo: &'static str,
    pub release_pubkey_hex: &'static str,
}

impl BuildInfo {
    #[must_use]
    pub fn current(flavor: &'static str) -> Self {
        let env_pubkey = env!("QDX_RELEASE_PUBKEY_HEX");
        let release_pubkey_hex = if env_pubkey.trim().is_empty() {
            DEFAULT_RELEASE_PUBKEY_HEX
        } else {
            env_pubkey
        };
        Self {
            version: env!("CARGO_PKG_VERSION"),
            target: env!("QDX_TARGET"),
            git_sha: env!("QDX_GIT_SHA"),
            build_date: env!("QDX_BUILD_DATE"),
            flavor,
            release_repo: env!("QDX_RELEASE_REPO"),
            release_pubkey_hex,
        }
    }

    #[must_use]
    pub fn artifact_key(&self) -> String {
        format!("{}:{}", self.target, self.flavor)
    }

    #[must_use]
    pub fn long_version(&self) -> String {
        if self.git_sha.is_empty() || self.git_sha == "unknown" {
            format!("{} ({}, {})", self.version, self.target, self.flavor)
        } else {
            format!(
                "{} ({}, {}, {})",
                self.version, self.git_sha, self.target, self.flavor
            )
        }
    }

    #[must_use]
    pub fn has_release_pubkey(&self) -> bool {
        !self.release_pubkey_hex.trim().is_empty()
    }

    #[must_use]
    pub fn expected_binary_name(&self) -> &'static str {
        if self.target.contains("windows") {
            "qdx.exe"
        } else {
            "qdx"
        }
    }
}

/// Strict SemVer 2.0.0 version supporting ordering and prerelease precedence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Vec<PreId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreId {
    Numeric(u64),
    AlphaNum(String),
}

impl SemVer {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(QdxError::Config("empty version string".into()));
        }
        if trimmed.len() > 128 || !trimmed.is_ascii() {
            return Err(QdxError::Config(format!("invalid version string '{trimmed}'")));
        }
        let s = trimmed.strip_prefix('v').unwrap_or(trimmed);
        // Strip optional +build metadata (ignored for precedence per SemVer 2.0.0).
        let (without_build, _build) = match s.split_once('+') {
            Some((left, right)) => {
                if right.is_empty()
                    || right.split('.').any(|seg| {
                        seg.is_empty()
                            || !seg
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
                {
                    return Err(QdxError::Config(format!(
                        "invalid build metadata in version '{trimmed}'"
                    )));
                }
                (left, Some(right))
            }
            None => (s, None),
        };
        let (core, pre_str) = match without_build.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (without_build, None),
        };
        let mut parts = core.split('.');
        let major_s = parts.next().unwrap_or("");
        let minor_s = parts.next().unwrap_or("");
        let patch_s = parts.next().unwrap_or("");
        if parts.next().is_some() {
            return Err(QdxError::Config(format!(
                "invalid version '{trimmed}': expected major.minor.patch"
            )));
        }
        let major = parse_numeric_no_leading_zero(major_s, trimmed)?;
        let minor = parse_numeric_no_leading_zero(minor_s, trimmed)?;
        let patch = parse_numeric_no_leading_zero(patch_s, trimmed)?;

        let mut pre = Vec::new();
        if let Some(p) = pre_str {
            if p.is_empty() {
                return Err(QdxError::Config(format!(
                    "invalid prerelease in version '{trimmed}'"
                )));
            }
            for seg in p.split('.') {
                if seg.is_empty()
                    || !seg
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return Err(QdxError::Config(format!(
                        "invalid prerelease identifier '{seg}' in version '{trimmed}'"
                    )));
                }
                if seg.bytes().all(|b| b.is_ascii_digit()) {
                    let n = parse_numeric_no_leading_zero(seg, trimmed)?;
                    pre.push(PreId::Numeric(n));
                } else {
                    pre.push(PreId::AlphaNum(seg.to_string()));
                }
            }
        }

        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

fn parse_numeric_no_leading_zero(seg: &str, full: &str) -> Result<u64> {
    if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
        return Err(QdxError::Config(format!(
            "invalid numeric component '{seg}' in version '{full}'"
        )));
    }
    if seg.len() > 1 && seg.starts_with('0') {
        return Err(QdxError::Config(format!(
            "leading zero not allowed in numeric component '{seg}' of version '{full}'"
        )));
    }
    seg.parse::<u64>()
        .map_err(|_| QdxError::Config(format!("numeric overflow in version '{full}'")))
}

impl Ord for PreId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::AlphaNum(_)) => Ordering::Less,
            (Self::AlphaNum(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNum(a), Self::AlphaNum(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch)) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (a, b) in self.pre.iter().zip(other.pre.iter()) {
                    match a.cmp(b) {
                        Ordering::Equal => continue,
                        ord => return ord,
                    }
                }
                self.pre.len().cmp(&other.pre.len())
            }
        }
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            f.write_str("-")?;
            for (i, id) in self.pre.iter().enumerate() {
                if i > 0 {
                    f.write_str(".")?;
                }
                match id {
                    PreId::Numeric(n) => write!(f, "{n}")?,
                    PreId::AlphaNum(s) => f.write_str(s)?,
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseArtifact {
    pub filename: String,
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub schema_version: u32,
    pub version: String,
    pub pub_date: String,
    pub notes_url: String,
    pub artifacts: BTreeMap<String, ReleaseArtifact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateOffer {
    pub current_version: String,
    pub latest_version: String,
    pub pub_date: String,
    pub notes_url: String,
    pub artifact_key: String,
    pub artifact: ReleaseArtifact,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum UpdateCheckResult {
    UpToDate {
        current_version: String,
        latest_version: String,
    },
    UpdateAvailable(UpdateOffer),
    NoArtifactForPlatform {
        current_version: String,
        latest_version: String,
        artifact_key: String,
        notes_url: String,
    },
}

/// Validates a release manifest, notes, or artifact download URL.
/// Rejects userinfo, non-HTTPS schemes (unless `allow_http_loopback` is true and
/// host is exact loopback), and hosts outside [`ALLOWED_RELEASE_HOSTS`].
pub fn validate_release_url(raw: &str, allow_http_loopback: bool) -> Result<Url> {
    let url = Url::parse(raw)
        .map_err(|err| QdxError::Config(format!("invalid release URL '{raw}': {err}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(QdxError::Config(format!(
            "release URL must not contain userinfo: '{raw}'"
        )));
    }
    let host = url
        .host_str()
        .ok_or_else(|| QdxError::Config(format!("release URL is missing a host: '{raw}'")))?
        .to_ascii_lowercase();

    let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]");
    if allow_http_loopback && is_loopback {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(QdxError::Config(format!(
                "unsupported release URL scheme '{}' in '{raw}'",
                url.scheme()
            )));
        }
        return Ok(url);
    }

    if url.scheme() != "https" {
        return Err(QdxError::Config(format!(
            "refusing non-HTTPS release URL: '{raw}'"
        )));
    }
    if !ALLOWED_RELEASE_HOSTS.contains(&host.as_str()) {
        return Err(QdxError::Config(format!(
            "refusing untrusted release host '{host}'"
        )));
    }
    Ok(url)
}

/// Validates a user-supplied release tag or version and returns canonical `v<semver>`.
pub fn validate_release_tag(raw: &str) -> Result<String> {
    let parsed = SemVer::parse(raw)?;
    Ok(format!("v{parsed}"))
}

pub fn parse_ed25519_pubkey_hex(hex_str: &str) -> Result<[u8; 32]> {
    let trimmed = hex_str.trim();
    if trimmed.is_empty() {
        return Err(QdxError::Config(
            "release signing public key is not embedded in this build; install an official release or rebuild with QDX_RELEASE_PUBKEY_HEX".into(),
        ));
    }
    let bytes = hex::decode(trimmed)
        .map_err(|err| QdxError::Config(format!("invalid Ed25519 public key hex: {err}")))?;
    bytes.try_into().map_err(|_| {
        QdxError::Config("invalid Ed25519 public key: expected exactly 32 bytes (64 hex chars)".into())
    })
}

/// Accepts either raw 64-byte Ed25519 signatures or UTF-8 trimmed 128-char hex strings.
pub fn parse_ed25519_signature(raw: &[u8]) -> Result<[u8; 64]> {
    if raw.len() > MAX_SIGNATURE_BYTES {
        return Err(QdxError::Config(format!(
            "release signature exceeds maximum allowed size ({MAX_SIGNATURE_BYTES} bytes)"
        )));
    }
    if raw.len() == 64 {
        let mut out = [0u8; 64];
        out.copy_from_slice(raw);
        return Ok(out);
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| QdxError::Config("release signature is neither 64 raw bytes nor valid hex".into()))?
        .trim();
    let bytes = hex::decode(text)
        .map_err(|err| QdxError::Config(format!("invalid Ed25519 signature hex: {err}")))?;
    bytes.try_into().map_err(|_| {
        QdxError::Config("invalid Ed25519 signature: expected exactly 64 bytes (128 hex chars)".into())
    })
}

pub fn verify_manifest_signature(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    pubkey_hex: &str,
) -> Result<()> {
    let pubkey = parse_ed25519_pubkey_hex(pubkey_hex)?;
    let sig = parse_ed25519_signature(sig_bytes)?;
    UnparsedPublicKey::new(&ED25519, &pubkey)
        .verify(manifest_bytes, &sig)
        .map_err(|_| {
            QdxError::Config(
                "release manifest Ed25519 signature verification failed; aborting update".into(),
            )
        })
}

/// Verifies signature FIRST (fail-closed) before parsing or validating manifest fields.
pub fn parse_and_verify_manifest(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    pubkey_hex: &str,
    allow_http_loopback: bool,
) -> Result<ReleaseManifest> {
    if manifest_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(QdxError::Config(format!(
            "release manifest exceeds maximum allowed size ({MAX_MANIFEST_BYTES} bytes)"
        )));
    }
    if sig_bytes.len() > MAX_SIGNATURE_BYTES {
        return Err(QdxError::Config(format!(
            "release signature exceeds maximum allowed size ({MAX_SIGNATURE_BYTES} bytes)"
        )));
    }
    verify_manifest_signature(manifest_bytes, sig_bytes, pubkey_hex)?;

    let manifest: ReleaseManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|err| QdxError::Config(format!("invalid release manifest JSON: {err}")))?;
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(QdxError::Config(format!(
            "unsupported release manifest schema_version {} (expected {MANIFEST_SCHEMA_VERSION})",
            manifest.schema_version
        )));
    }
    let _ = SemVer::parse(&manifest.version)?;
    let _ = validate_release_url(&manifest.notes_url, allow_http_loopback)?;

    for (key, artifact) in &manifest.artifacts {
        if artifact.filename.is_empty()
            || artifact.filename.contains('/')
            || artifact.filename.contains('\\')
            || artifact.filename.contains("..")
        {
            return Err(QdxError::Config(format!(
                "invalid artifact filename '{}' for '{key}'",
                artifact.filename
            )));
        }
        let _ = validate_release_url(&artifact.url, allow_http_loopback)?;
        if artifact.size == 0 || artifact.size > MAX_ARTIFACT_BYTES {
            return Err(QdxError::Config(format!(
                "invalid artifact size {} for '{key}' (must be 1..={MAX_ARTIFACT_BYTES})",
                artifact.size
            )));
        }
        let digest = hex::decode(artifact.sha256.trim())
            .map_err(|err| QdxError::Config(format!("invalid sha256 hex for '{key}': {err}")))?;
        if digest.len() != 32 {
            return Err(QdxError::Config(format!(
                "invalid sha256 length for '{key}': expected 32 bytes (64 hex chars)"
            )));
        }
    }

    Ok(manifest)
}

pub fn verify_sha256_hex(actual_digest: &[u8], expected_hex: &str) -> Result<()> {
    let expected = hex::decode(expected_hex.trim())
        .map_err(|err| QdxError::Config(format!("invalid expected sha256 hex: {err}")))?;
    if expected.len() != 32 {
        return Err(QdxError::Config(
            "invalid expected sha256: expected 32 bytes (64 hex chars)".into(),
        ));
    }
    if !constant_time_eq(actual_digest, &expected) {
        return Err(QdxError::Config(format!(
            "downloaded artifact SHA-256 mismatch (expected {}, got {})",
            hex::encode(&expected),
            hex::encode(actual_digest)
        )));
    }
    Ok(())
}

/// Cached result of the most recent update check (`<config_dir>/update-check.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckCache {
    pub checked_at: DateTime<Utc>,
    pub current_version: String,
    pub latest_version: String,
    pub notes_url: String,
    pub artifact_available: bool,
}

pub struct UpdateCacheStore {
    path: PathBuf,
}

impl UpdateCacheStore {
    pub fn default_store() -> Result<Self> {
        Ok(Self::with_dir(&default_config_dir()?))
    }

    #[must_use]
    pub fn with_dir(dir: &Path) -> Self {
        Self {
            path: dir.join("update-check.json"),
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<Option<UpdateCheckCache>> {
        if !self.path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&self.path)?;
        let parsed: UpdateCheckCache =
            serde_json::from_str(&raw).map_err(|err| QdxError::Config(err.to_string()))?;
        Ok(Some(parsed))
    }

    pub fn save(&self, cache: &UpdateCheckCache) -> Result<()> {
        let encoded = serde_json::to_vec_pretty(cache)
            .map_err(|err| QdxError::Config(err.to_string()))?;
        write_private_file(&self.path, &encoded)
    }

    #[must_use]
    pub fn is_fresh(cache: &UpdateCheckCache, now: DateTime<Utc>, ttl_secs: i64) -> bool {
        let age = now.signed_duration_since(cache.checked_at).num_seconds();
        (0..ttl_secs).contains(&age)
    }
}

/// Returns `true` when `QDX_NO_UPDATE_CHECK` or `CI` disables background update checks.
#[must_use]
pub fn is_auto_update_check_disabled_by_env() -> bool {
    let opt_out = std::env::var("QDX_NO_UPDATE_CHECK")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    if opt_out {
        return true;
    }
    std::env::var("CI").ok().is_some_and(|v| {
        let lower = v.trim().to_ascii_lowercase();
        !lower.is_empty() && lower != "0" && lower != "false"
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallManagement {
    SelfManaged,
    ExternallyManaged {
        manager: &'static str,
        upgrade_command: &'static str,
    },
}

/// Detects package managers so `qdx update` never overwrites externally managed binaries.
#[must_use]
pub fn detect_install_management(exe_path: &Path) -> InstallManagement {
    let resolved = fs::canonicalize(exe_path).unwrap_or_else(|_| exe_path.to_path_buf());
    let path_str = resolved.to_string_lossy();
    let lower = path_str.to_ascii_lowercase();

    if path_str.contains("/opt/homebrew/")
        || path_str.contains("/usr/local/Cellar/")
        || path_str.contains("/home/linuxbrew/")
    {
        return InstallManagement::ExternallyManaged {
            manager: "Homebrew",
            upgrade_command: "brew upgrade qdx",
        };
    }
    if path_str.contains("/nix/store/") {
        return InstallManagement::ExternallyManaged {
            manager: "Nix",
            upgrade_command: "nix profile upgrade qdx",
        };
    }
    if path_str.contains("/snap/") {
        return InstallManagement::ExternallyManaged {
            manager: "Snap",
            upgrade_command: "snap refresh qdx",
        };
    }
    if lower.contains("\\scoop\\apps\\") {
        return InstallManagement::ExternallyManaged {
            manager: "Scoop",
            upgrade_command: "scoop update qdx",
        };
    }
    if lower.contains("\\microsoft\\winget\\") {
        return InstallManagement::ExternallyManaged {
            manager: "winget",
            upgrade_command: "winget upgrade qdx",
        };
    }
    if path_str.starts_with("/usr/bin/") {
        return InstallManagement::ExternallyManaged {
            manager: "system package manager",
            upgrade_command: "upgrade qdx through your OS package manager",
        };
    }
    InstallManagement::SelfManaged
}

/// Verifies a staged binary executes `--version` cleanly and reports `expected_version`.
pub fn smoke_test_staged_binary(staged_path: &Path, expected_version: &str) -> Result<()> {
    let output = Command::new(staged_path)
        .arg("--version")
        .env("QDX_NO_UPDATE_CHECK", "1")
        .output()
        .map_err(|err| {
            QdxError::Config(format!(
                "failed running smoke test on staged binary '{}': {err}",
                staged_path.display()
            ))
        })?;
    if !output.status.success() {
        return Err(QdxError::Config(format!(
            "staged binary smoke test failed with exit status {}",
            output.status
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let expected = expected_version.trim().strip_prefix('v').unwrap_or(expected_version.trim());
    if !stdout.contains(expected) {
        return Err(QdxError::Config(format!(
            "staged binary reported unexpected version output: '{}'",
            stdout.trim()
        )));
    }
    Ok(())
}

/// Atomically replaces `target_exe` with `staged_path` (assumed on the same filesystem).
pub fn replace_executable_atomically(staged_path: &Path, target_exe: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        fs::set_permissions(staged_path, perms)?;
        fs::rename(staged_path, target_exe)?;
        Ok(())
    }

    #[cfg(windows)]
    {
        let backup = windows_backup_path(target_exe);
        let _ = fs::remove_file(&backup);
        let had_existing = target_exe.exists();
        if had_existing {
            fs::rename(target_exe, &backup)?;
        }
        if let Err(err) = fs::rename(staged_path, target_exe) {
            if had_existing {
                let _ = fs::rename(&backup, target_exe);
            }
            return Err(QdxError::Io(err));
        }
        Ok(())
    }
}

#[cfg(windows)]
fn windows_backup_path(exe_path: &Path) -> PathBuf {
    let mut name = exe_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "qdx.exe".into());
    name.push(".old");
    exe_path.with_file_name(name)
}

/// Best-effort cleanup of `<exe>.old` left behind by a prior Windows self-update.
pub fn cleanup_stale_windows_backup(current_exe: &Path) {
    #[cfg(windows)]
    {
        let backup = windows_backup_path(current_exe);
        if backup.exists() {
            let _ = fs::remove_file(backup);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = current_exe;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use tempfile::TempDir;

    fn test_keypair() -> (Ed25519KeyPair, String) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_hex = hex::encode(kp.public_key().as_ref());
        (kp, pub_hex)
    }

    fn sample_manifest_json(version: &str, url: &str) -> Vec<u8> {
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            "aarch64-apple-darwin:desktop".to_string(),
            ReleaseArtifact {
                filename: format!("qdx-v{version}-aarch64-apple-darwin.zip"),
                url: url.to_string(),
                sha256: "a".repeat(64),
                size: 1234,
            },
        );
        let manifest = ReleaseManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            version: version.to_string(),
            pub_date: "2026-12-28T10:00:00Z".to_string(),
            notes_url: format!("https://github.com/raihanlh/qdx/releases/tag/v{version}"),
            artifacts,
        };
        serde_json::to_vec_pretty(&manifest).unwrap()
    }

    #[test]
    fn semver_parse_and_ordering() {
        let v010 = SemVer::parse("0.1.0").unwrap();
        let v010_v = SemVer::parse("v0.1.0+build.123").unwrap();
        assert_eq!(v010, v010_v);

        let alpha1 = SemVer::parse("1.0.0-alpha.1").unwrap();
        let alpha_beta = SemVer::parse("1.0.0-alpha.beta").unwrap();
        let beta2 = SemVer::parse("1.0.0-beta.2").unwrap();
        let beta11 = SemVer::parse("1.0.0-beta.11").unwrap();
        let rc1 = SemVer::parse("1.0.0-rc.1").unwrap();
        let stable = SemVer::parse("1.0.0").unwrap();
        assert!(alpha1 < alpha_beta);
        assert!(alpha_beta < beta2);
        assert!(beta2 < beta11);
        assert!(beta11 < rc1);
        assert!(rc1 < stable);

        assert!(SemVer::parse("").is_err());
        assert!(SemVer::parse("1.2").is_err());
        assert!(SemVer::parse("01.2.3").is_err());
        assert!(SemVer::parse("1.0.0-01").is_err());
        assert!(SemVer::parse("1.0.0-").is_err());
    }

    #[test]
    fn ed25519_manifest_verification_and_fail_closed() {
        let (kp, pub_hex) = test_keypair();
        let (_, other_pub_hex) = test_keypair();
        let manifest_bytes = sample_manifest_json(
            "0.2.0",
            "https://github.com/raihanlh/qdx/releases/download/v0.2.0/qdx-v0.2.0-aarch64-apple-darwin.zip",
        );
        let sig = kp.sign(&manifest_bytes);
        let sig_hex = format!("{}\n", hex::encode(sig.as_ref()));

        // Hex signature passes.
        let parsed =
            parse_and_verify_manifest(&manifest_bytes, sig_hex.as_bytes(), &pub_hex, false)
                .unwrap();
        assert_eq!(parsed.version, "0.2.0");

        // Raw 64-byte signature passes.
        let parsed_raw =
            parse_and_verify_manifest(&manifest_bytes, sig.as_ref(), &pub_hex, false).unwrap();
        assert_eq!(parsed_raw.version, "0.2.0");

        // Tampered manifest fails.
        let mut tampered = manifest_bytes.clone();
        tampered.push(b' ');
        assert!(parse_and_verify_manifest(&tampered, sig_hex.as_bytes(), &pub_hex, false).is_err());

        // Wrong key fails.
        assert!(
            parse_and_verify_manifest(&manifest_bytes, sig_hex.as_bytes(), &other_pub_hex, false)
                .is_err()
        );

        // Missing/empty public key fails closed.
        let err = parse_and_verify_manifest(&manifest_bytes, sig_hex.as_bytes(), "", false)
            .unwrap_err();
        assert!(err.to_string().contains("QDX_RELEASE_PUBKEY_HEX"));
    }

    #[test]
    fn url_and_tag_validation() {
        assert!(
            validate_release_url(
                "https://github.com/raihanlh/qdx/releases/latest/download/manifest.json",
                false
            )
            .is_ok()
        );
        assert!(
            validate_release_url(
                "https://objects.githubusercontent.com/some/asset.zip",
                false
            )
            .is_ok()
        );
        assert!(validate_release_url("http://github.com/raihanlh/qdx", false).is_err());
        assert!(validate_release_url("https://evil.example.com/asset.zip", false).is_err());
        assert!(
            validate_release_url("https://user:pass@github.com/raihanlh/qdx", false).is_err()
        );
        assert!(validate_release_url("http://127.0.0.1:8080/manifest.json", false).is_err());
        assert!(validate_release_url("http://127.0.0.1:8080/manifest.json", true).is_ok());

        assert_eq!(validate_release_tag("0.2.0").unwrap(), "v0.2.0");
        assert_eq!(validate_release_tag("v0.2.0-rc.1").unwrap(), "v0.2.0-rc.1");
        assert!(validate_release_tag("../../evil").is_err());
    }

    #[test]
    fn cache_store_roundtrip_and_freshness() {
        let dir = TempDir::new().unwrap();
        let store = UpdateCacheStore::with_dir(dir.path());
        assert!(store.load().unwrap().is_none());

        let now = Utc::now();
        let entry = UpdateCheckCache {
            checked_at: now,
            current_version: "0.1.0".into(),
            latest_version: "0.2.0".into(),
            notes_url: "https://github.com/raihanlh/qdx/releases/tag/v0.2.0".into(),
            artifact_available: true,
        };
        store.save(&entry).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = store.load().unwrap().unwrap();
        assert_eq!(loaded, entry);
        assert!(UpdateCacheStore::is_fresh(
            &loaded,
            now + chrono::Duration::seconds(60),
            DEFAULT_UPDATE_CHECK_TTL_SECS
        ));
        assert!(!UpdateCacheStore::is_fresh(
            &loaded,
            now + chrono::Duration::seconds(DEFAULT_UPDATE_CHECK_TTL_SECS + 10),
            DEFAULT_UPDATE_CHECK_TTL_SECS
        ));
    }

    #[test]
    fn detect_install_management_paths() {
        assert_eq!(
            detect_install_management(Path::new("/opt/homebrew/bin/qdx")),
            InstallManagement::ExternallyManaged {
                manager: "Homebrew",
                upgrade_command: "brew upgrade qdx",
            }
        );
        assert_eq!(
            detect_install_management(Path::new("/nix/store/abc-qdx/bin/qdx")),
            InstallManagement::ExternallyManaged {
                manager: "Nix",
                upgrade_command: "nix profile upgrade qdx",
            }
        );
        assert_eq!(
            detect_install_management(Path::new(r"C:\Users\dev\scoop\apps\qdx\current\qdx.exe")),
            InstallManagement::ExternallyManaged {
                manager: "Scoop",
                upgrade_command: "scoop update qdx",
            }
        );
        assert_eq!(
            detect_install_management(Path::new("/usr/bin/qdx")),
            InstallManagement::ExternallyManaged {
                manager: "system package manager",
                upgrade_command: "upgrade qdx through your OS package manager",
            }
        );
        assert_eq!(
            detect_install_management(Path::new("/Users/dev/.local/bin/qdx")),
            InstallManagement::SelfManaged
        );
        assert_eq!(
            detect_install_management(Path::new("/Users/dev/.cargo/bin/qdx")),
            InstallManagement::SelfManaged
        );
    }

    #[cfg(unix)]
    #[test]
    fn smoke_test_and_atomic_replace_unix() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("qdx");
        let staged = dir.path().join(".qdx.new");
        fs::write(&target, b"#!/bin/sh\necho 'qdx 0.1.0'\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&staged, b"#!/bin/sh\necho 'qdx 0.2.0 (test)'\n").unwrap();
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o755)).unwrap();

        smoke_test_staged_binary(&staged, "0.2.0").unwrap();
        assert!(smoke_test_staged_binary(&staged, "9.9.9").is_err());

        replace_executable_atomically(&staged, &target).unwrap();
        assert!(!staged.exists());
        let out = Command::new(&target).arg("--version").output().unwrap();
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("0.2.0"));
    }
}
