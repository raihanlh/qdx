use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures::StreamExt;
use qdx_core::updater::{
    BuildInfo, InstallManagement, MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES, MAX_SIGNATURE_BYTES,
    SemVer, UpdateCheckResult, UpdateOffer, detect_install_management, parse_and_verify_manifest,
    replace_executable_atomically, smoke_test_staged_binary, validate_release_tag,
    validate_release_url, verify_sha256_hex,
};
use qdx_core::{QdxError, Result};
use reqwest::redirect::Policy;
use ring::digest::{Context as DigestContext, SHA256};
use zip::ZipArchive;

const DEFAULT_GITHUB_BASE_URL: &str = "https://github.com";
const MAX_REDIRECT_HOPS: usize = 5;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadProgress {
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallOutcome {
    pub previous_version: String,
    pub new_version: String,
    pub installed_path: PathBuf,
}

/// RAII guard removing temporary staging files on error or panic unless disarmed.
struct TempFileGuard {
    path: PathBuf,
    active: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub struct UpdateClient {
    base_url: String,
    allow_http_loopback: bool,
    pubkey_hex: String,
    http: reqwest::Client,
}

impl UpdateClient {
    pub fn for_build(build: &BuildInfo) -> Result<Self> {
        Self::build(
            DEFAULT_GITHUB_BASE_URL.to_string(),
            build.release_pubkey_hex.to_string(),
            build.version,
            false,
        )
    }

    /// Creates a client targeting a local loopback test server (HTTP allowed only for loopback).
    pub fn with_test_server(base_url: String, pubkey_hex: String) -> Result<Self> {
        let _ = validate_release_url(&base_url, true)?;
        Self::build(base_url, pubkey_hex, "0.1.0-test", true)
    }

    fn build(
        base_url: String,
        pubkey_hex: String,
        user_agent_version: &str,
        allow_http_loopback: bool,
    ) -> Result<Self> {
        let redirect = Policy::custom(move |attempt| {
            if attempt.previous().len() >= MAX_REDIRECT_HOPS {
                return attempt.error("too many redirects while fetching release asset");
            }
            if let Err(err) = validate_release_url(attempt.url().as_str(), allow_http_loopback) {
                return attempt.error(err.to_string());
            }
            attempt.follow()
        });
        let http = reqwest::Client::builder()
            .user_agent(format!("qdx/{user_agent_version}"))
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(redirect)
            .build()
            .map_err(|err| QdxError::Config(format!("failed building update HTTP client: {err}")))?;

        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            allow_http_loopback,
            pubkey_hex,
            http,
        })
    }

    /// Downloads and cryptographically verifies the release manifest and compares versions.
    pub async fn check_for_update(
        &self,
        build: &BuildInfo,
        requested_version: Option<&str>,
    ) -> Result<UpdateCheckResult> {
        if !build.has_release_pubkey() && self.pubkey_hex.trim().is_empty() {
            return Err(QdxError::Config(
                "release signing public key is not embedded in this build; install an official release or rebuild with QDX_RELEASE_PUBKEY_HEX".into(),
            ));
        }
        let repo = build.release_repo.trim_matches('/');
        let (manifest_url, sig_url) = match requested_version {
            None => (
                format!("{}/{repo}/releases/latest/download/manifest.json", self.base_url),
                format!(
                    "{}/{repo}/releases/latest/download/manifest.json.sig",
                    self.base_url
                ),
            ),
            Some(raw) => {
                let tag = validate_release_tag(raw)?;
                (
                    format!("{}/{repo}/releases/download/{tag}/manifest.json", self.base_url),
                    format!(
                        "{}/{repo}/releases/download/{tag}/manifest.json.sig",
                        self.base_url
                    ),
                )
            }
        };

        let _ = validate_release_url(&manifest_url, self.allow_http_loopback)?;
        let _ = validate_release_url(&sig_url, self.allow_http_loopback)?;

        let manifest_bytes = self
            .fetch_bounded(&manifest_url, MAX_MANIFEST_BYTES, "release manifest")
            .await?;
        let sig_bytes = self
            .fetch_bounded(&sig_url, MAX_SIGNATURE_BYTES, "release manifest signature")
            .await?;

        let manifest = parse_and_verify_manifest(
            &manifest_bytes,
            &sig_bytes,
            &self.pubkey_hex,
            self.allow_http_loopback,
        )?;

        let current = SemVer::parse(build.version)?;
        let latest = SemVer::parse(&manifest.version)?;
        if requested_version.is_none() && latest <= current {
            return Ok(UpdateCheckResult::UpToDate {
                current_version: build.version.to_string(),
                latest_version: manifest.version,
            });
        }

        let artifact_key = build.artifact_key();
        match manifest.artifacts.get(&artifact_key) {
            Some(artifact) => Ok(UpdateCheckResult::UpdateAvailable(UpdateOffer {
                current_version: build.version.to_string(),
                latest_version: manifest.version,
                pub_date: manifest.pub_date,
                notes_url: manifest.notes_url,
                artifact_key,
                artifact: artifact.clone(),
            })),
            None => Ok(UpdateCheckResult::NoArtifactForPlatform {
                current_version: build.version.to_string(),
                latest_version: manifest.version,
                artifact_key,
                notes_url: manifest.notes_url,
            }),
        }
    }

    async fn fetch_bounded(&self, url: &str, max_bytes: usize, label: &str) -> Result<Vec<u8>> {
        let resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|err| QdxError::Config(format!("failed fetching {label}: {err}")))?;
        if !resp.status().is_success() {
            return Err(QdxError::Config(format!(
                "failed fetching {label} from '{url}': HTTP {}",
                resp.status()
            )));
        }
        if let Some(len) = resp.content_length()
            && len > max_bytes as u64
        {
            return Err(QdxError::Config(format!(
                "{label} exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }
        let mut out = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let bytes =
                chunk.map_err(|err| QdxError::Config(format!("failed reading {label}: {err}")))?;
            if out.len().saturating_add(bytes.len()) > max_bytes {
                return Err(QdxError::Config(format!(
                    "{label} exceeds maximum allowed size ({max_bytes} bytes)"
                )));
            }
            out.extend_from_slice(&bytes);
        }
        Ok(out)
    }

    /// Streams, SHA-256 verifies, extracts, smoke-tests, and atomically installs `offer`.
    pub async fn download_and_install<F>(
        &self,
        build: &BuildInfo,
        offer: &UpdateOffer,
        target_exe: &Path,
        mut on_progress: F,
    ) -> Result<InstallOutcome>
    where
        F: FnMut(DownloadProgress),
    {
        if let InstallManagement::ExternallyManaged {
            manager,
            upgrade_command,
        } = detect_install_management(target_exe)
        {
            return Err(QdxError::Config(format!(
                "qdx at '{}' is managed by {manager}; run `{upgrade_command}` instead",
                target_exe.display()
            )));
        }

        let _ = validate_release_url(&offer.artifact.url, self.allow_http_loopback)?;
        if offer.artifact.size == 0 || offer.artifact.size > MAX_ARTIFACT_BYTES {
            return Err(QdxError::Config(format!(
                "invalid release artifact size {} (must be 1..={MAX_ARTIFACT_BYTES})",
                offer.artifact.size
            )));
        }

        let target_dir = target_exe.parent().ok_or_else(|| {
            QdxError::Config(format!(
                "cannot determine parent directory of executable '{}'",
                target_exe.display()
            ))
        })?;
        let nonce = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let download_path = target_dir.join(format!(".qdx-download-{pid}-{nonce}.zip"));
        let staged_path = target_dir.join(format!(".qdx-staged-{pid}-{nonce}"));

        // Create the download file before hitting the network so non-writable install dirs fail fast.
        let mut download_file = File::create(&download_path).map_err(|err| {
            QdxError::Config(format!(
                "cannot write to install directory '{}': {err}",
                target_dir.display()
            ))
        })?;
        let download_guard = TempFileGuard::new(download_path);
        let mut staged_guard = TempFileGuard::new(staged_path);

        let resp = self
            .http
            .get(&offer.artifact.url)
            .send()
            .await
            .map_err(|err| QdxError::Config(format!("failed downloading release archive: {err}")))?;
        if !resp.status().is_success() {
            return Err(QdxError::Config(format!(
                "failed downloading release archive: HTTP {}",
                resp.status()
            )));
        }
        let total_bytes = resp.content_length().or(Some(offer.artifact.size));

        let mut hasher = DigestContext::new(&SHA256);
        let mut downloaded: u64 = 0;
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let bytes = chunk
                .map_err(|err| QdxError::Config(format!("failed reading release archive: {err}")))?;
            downloaded = downloaded.saturating_add(bytes.len() as u64);
            if downloaded > MAX_ARTIFACT_BYTES {
                return Err(QdxError::Config(format!(
                    "downloaded archive exceeds maximum allowed size ({MAX_ARTIFACT_BYTES} bytes)"
                )));
            }
            hasher.update(&bytes);
            download_file.write_all(&bytes)?;
            on_progress(DownloadProgress {
                downloaded_bytes: downloaded,
                total_bytes,
            });
        }
        download_file.flush()?;
        drop(download_file);

        if downloaded != offer.artifact.size {
            return Err(QdxError::Config(format!(
                "downloaded archive size mismatch (expected {} bytes, got {downloaded} bytes)",
                offer.artifact.size
            )));
        }
        let digest = hasher.finish();
        verify_sha256_hex(digest.as_ref(), &offer.artifact.sha256)?;

        extract_expected_binary(
            download_guard.path(),
            staged_guard.path(),
            build.expected_binary_name(),
        )?;
        // Done with the zip archive; drop guard cleans it up immediately.
        drop(download_guard);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(staged_guard.path(), fs::Permissions::from_mode(0o755))?;
        }

        smoke_test_staged_binary(staged_guard.path(), &offer.latest_version)?;
        replace_executable_atomically(staged_guard.path(), target_exe)?;
        staged_guard.disarm();

        Ok(InstallOutcome {
            previous_version: build.version.to_string(),
            new_version: offer.latest_version.clone(),
            installed_path: target_exe.to_path_buf(),
        })
    }
}

/// Extracts only the single expected binary from a zip archive while rejecting
/// path traversal, symlinks, and oversized payloads.
fn extract_expected_binary(
    zip_path: &Path,
    dest_path: &Path,
    expected_name: &str,
) -> Result<()> {
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)
        .map_err(|err| QdxError::Config(format!("invalid release zip archive: {err}")))?;

    let mut matched_index: Option<usize> = None;
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|err| QdxError::Config(format!("corrupt zip entry {i}: {err}")))?;
        let raw_name = entry
            .name()
            .map_err(|err| QdxError::Config(format!("invalid UTF-8 zip entry name {i}: {err}")))?
            .into_owned();
        if raw_name.contains('\\') || raw_name.starts_with('/') {
            return Err(QdxError::Config(format!(
                "refusing unsafe zip entry path '{raw_name}'"
            )));
        }
        let path = Path::new(&raw_name);
        let mut normal_components = Vec::new();
        for comp in path.components() {
            match comp {
                Component::Normal(s) => normal_components.push(s.to_string_lossy().to_string()),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(QdxError::Config(format!(
                        "refusing path-traversal zip entry '{raw_name}'"
                    )));
                }
            }
        }
        if entry.is_symlink()
            || entry
                .unix_mode()
                .is_some_and(|mode| (mode & 0o170000) == 0o120000)
        {
            return Err(QdxError::Config(format!(
                "refusing symlink entry '{raw_name}' in release archive"
            )));
        }
        if entry.is_dir() {
            continue;
        }
        let is_expected = match normal_components.as_slice() {
            [file_name] => file_name == expected_name,
            [_top_dir, file_name] => file_name == expected_name,
            _ => false,
        };
        if is_expected {
            if matched_index.is_some() {
                return Err(QdxError::Config(format!(
                    "release archive contains multiple '{expected_name}' entries"
                )));
            }
            matched_index = Some(i);
        }
    }

    let idx = matched_index.ok_or_else(|| {
        QdxError::Config(format!(
            "release archive does not contain expected binary '{expected_name}'"
        ))
    })?;
    let entry = archive
        .by_index(idx)
        .map_err(|err| QdxError::Config(format!("failed opening '{expected_name}' in zip: {err}")))?;
    let mut bounded = entry.take(MAX_ARTIFACT_BYTES + 1);
    let mut out = File::create(dest_path)?;
    let written = std::io::copy(&mut bounded, &mut out)?;
    if written > MAX_ARTIFACT_BYTES {
        return Err(QdxError::Config(format!(
            "extracted binary exceeds maximum allowed size ({MAX_ARTIFACT_BYTES} bytes)"
        )));
    }
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode, header};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use qdx_core::updater::{MANIFEST_SCHEMA_VERSION, ReleaseArtifact, ReleaseManifest};
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use tempfile::TempDir;
    use zip::write::SimpleFileOptions;

    #[derive(Clone)]
    struct TestServerState {
        manifest: Vec<u8>,
        sig: Vec<u8>,
        zip_bytes: Vec<u8>,
        redirect_to: Option<String>,
    }

    fn build_zip(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let cursor = std::io::Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(cursor);
        for (name, data, mode) in entries {
            let opts = SimpleFileOptions::default().unix_permissions(*mode);
            writer.start_file(*name, opts).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    fn keypair() -> (Ed25519KeyPair, String) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_hex = hex::encode(kp.public_key().as_ref());
        (kp, pub_hex)
    }

    async fn spawn_test_server(state: TestServerState) -> String {
        let app = Router::new()
            .route(
                "/raihanlh/qdx/releases/latest/download/manifest.json",
                get(|State(s): State<Arc<TestServerState>>| async move {
                    if let Some(loc) = &s.redirect_to {
                        let mut headers = HeaderMap::new();
                        headers.insert(header::LOCATION, loc.parse().unwrap());
                        return (StatusCode::FOUND, headers, Vec::new()).into_response();
                    }
                    (StatusCode::OK, s.manifest.clone()).into_response()
                }),
            )
            .route(
                "/raihanlh/qdx/releases/latest/download/manifest.json.sig",
                get(|State(s): State<Arc<TestServerState>>| async move {
                    (StatusCode::OK, s.sig.clone())
                }),
            )
            .route(
                "/raihanlh/qdx/releases/download/v9.9.9/qdx.zip",
                get(|State(s): State<Arc<TestServerState>>| async move {
                    (StatusCode::OK, s.zip_bytes.clone())
                }),
            )
            .with_state(Arc::new(state));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    fn make_manifest(base_url: &str, zip_bytes: &[u8], kp: &Ed25519KeyPair) -> (Vec<u8>, Vec<u8>) {
        let sha256 = hex::encode(ring::digest::digest(&SHA256, zip_bytes).as_ref());
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            "test-target:desktop".to_string(),
            ReleaseArtifact {
                filename: "qdx.zip".to_string(),
                url: format!("{base_url}/raihanlh/qdx/releases/download/v9.9.9/qdx.zip"),
                sha256,
                size: zip_bytes.len() as u64,
            },
        );
        let manifest = ReleaseManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            version: "9.9.9".to_string(),
            pub_date: "2026-12-28T10:00:00Z".to_string(),
            notes_url: format!("{base_url}/raihanlh/qdx/releases/tag/v9.9.9"),
            artifacts,
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let sig = kp.sign(&manifest_bytes);
        let sig_bytes = format!("{}\n", hex::encode(sig.as_ref())).into_bytes();
        (manifest_bytes, sig_bytes)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn end_to_end_update_installs_and_cleans_up() {
        use std::os::unix::fs::PermissionsExt;
        let (kp, pub_hex) = keypair();
        let script = b"#!/bin/sh\necho 'qdx 9.9.9 (test-target, desktop)'\n";
        let zip_bytes = build_zip(&[("qdx", script, 0o100755)]);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let (manifest, sig) = make_manifest(&base_url, &zip_bytes, &kp);
        let state = Arc::new(TestServerState {
            manifest,
            sig,
            zip_bytes,
            redirect_to: None,
        });
        let app = Router::new()
            .route(
                "/raihanlh/qdx/releases/latest/download/manifest.json",
                get(|State(s): State<Arc<TestServerState>>| async move { s.manifest.clone() }),
            )
            .route(
                "/raihanlh/qdx/releases/latest/download/manifest.json.sig",
                get(|State(s): State<Arc<TestServerState>>| async move { s.sig.clone() }),
            )
            .route(
                "/raihanlh/qdx/releases/download/v9.9.9/qdx.zip",
                get(|State(s): State<Arc<TestServerState>>| async move { s.zip_bytes.clone() }),
            )
            .with_state(state);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let build = BuildInfo {
            version: "0.1.0",
            target: "test-target",
            git_sha: "deadbeef",
            build_date: "",
            flavor: "desktop",
            release_repo: "raihanlh/qdx",
            release_pubkey_hex: "non-empty",
        };
        let client = UpdateClient::with_test_server(base_url, pub_hex).unwrap();
        let check = client.check_for_update(&build, None).await.unwrap();
        let offer = match check {
            UpdateCheckResult::UpdateAvailable(o) => o,
            other => panic!("expected UpdateAvailable, got {other:?}"),
        };

        let dir = TempDir::new().unwrap();
        let target_exe = dir.path().join("qdx");
        fs::write(&target_exe, b"#!/bin/sh\necho 'qdx 0.1.0'\n").unwrap();
        fs::set_permissions(&target_exe, fs::Permissions::from_mode(0o755)).unwrap();

        let mut progress_calls = 0usize;
        let outcome = client
            .download_and_install(&build, &offer, &target_exe, |_| {
                progress_calls += 1;
            })
            .await
            .unwrap();
        assert_eq!(outcome.new_version, "9.9.9");
        assert!(progress_calls >= 1);

        let out = std::process::Command::new(&target_exe)
            .arg("--version")
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains("9.9.9"));

        let remaining: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(remaining.len(), 1, "no temp files should remain");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn corrupted_archive_fails_and_leaves_target_untouched() {
        use std::os::unix::fs::PermissionsExt;
        let (kp, pub_hex) = keypair();
        let good_zip = build_zip(&[("qdx", b"#!/bin/sh\necho 'qdx 9.9.9'\n", 0o100755)]);
        let mut bad_zip = good_zip.clone();
        bad_zip[0] ^= 0xff;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let (manifest, sig) = make_manifest(&base_url, &good_zip, &kp);
        let state = Arc::new(TestServerState {
            manifest,
            sig,
            zip_bytes: bad_zip,
            redirect_to: None,
        });
        let app = Router::new()
            .route(
                "/raihanlh/qdx/releases/latest/download/manifest.json",
                get(|State(s): State<Arc<TestServerState>>| async move { s.manifest.clone() }),
            )
            .route(
                "/raihanlh/qdx/releases/latest/download/manifest.json.sig",
                get(|State(s): State<Arc<TestServerState>>| async move { s.sig.clone() }),
            )
            .route(
                "/raihanlh/qdx/releases/download/v9.9.9/qdx.zip",
                get(|State(s): State<Arc<TestServerState>>| async move { s.zip_bytes.clone() }),
            )
            .with_state(state);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let build = BuildInfo {
            version: "0.1.0",
            target: "test-target",
            git_sha: "deadbeef",
            build_date: "",
            flavor: "desktop",
            release_repo: "raihanlh/qdx",
            release_pubkey_hex: "non-empty",
        };
        let client = UpdateClient::with_test_server(base_url, pub_hex).unwrap();
        let UpdateCheckResult::UpdateAvailable(offer) =
            client.check_for_update(&build, None).await.unwrap()
        else {
            panic!("expected offer");
        };

        let dir = TempDir::new().unwrap();
        let target_exe = dir.path().join("qdx");
        fs::write(&target_exe, b"#!/bin/sh\necho 'qdx 0.1.0'\n").unwrap();
        fs::set_permissions(&target_exe, fs::Permissions::from_mode(0o755)).unwrap();

        let err = client
            .download_and_install(&build, &offer, &target_exe, |_| {})
            .await
            .unwrap_err();
        assert!(err.to_string().contains("SHA-256 mismatch"), "{err}");

        let out = std::process::Command::new(&target_exe)
            .arg("--version")
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains("0.1.0"));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn tampered_manifest_and_disallowed_redirect_are_rejected() {
        let (kp, pub_hex) = keypair();
        let base_url = spawn_test_server(TestServerState {
            manifest: b"{\"tampered\":true}".to_vec(),
            sig: vec![0u8; 64],
            zip_bytes: Vec::new(),
            redirect_to: None,
        })
        .await;
        let build = BuildInfo {
            version: "0.1.0",
            target: "test-target",
            git_sha: "deadbeef",
            build_date: "",
            flavor: "desktop",
            release_repo: "raihanlh/qdx",
            release_pubkey_hex: "non-empty",
        };
        let client = UpdateClient::with_test_server(base_url, pub_hex.clone()).unwrap();
        assert!(client.check_for_update(&build, None).await.is_err());

        let (manifest, sig) = make_manifest("http://127.0.0.1:1", b"x", &kp);
        let redir_url = spawn_test_server(TestServerState {
            manifest,
            sig,
            zip_bytes: Vec::new(),
            redirect_to: Some("https://evil.example.com/manifest.json".to_string()),
        })
        .await;
        let redir_client = UpdateClient::with_test_server(redir_url, pub_hex).unwrap();
        assert!(redir_client.check_for_update(&build, None).await.is_err());
    }

    #[test]
    fn zip_extraction_rejects_traversal_and_symlinks() {
        let dir = TempDir::new().unwrap();
        let dest = dir.path().join("out");

        let traversal_zip = dir.path().join("traversal.zip");
        fs::write(&traversal_zip, build_zip(&[("../qdx", b"evil", 0o100755)])).unwrap();
        assert!(extract_expected_binary(&traversal_zip, &dest, "qdx").is_err());

        let symlink_zip = dir.path().join("symlink.zip");
        let mut sym_writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        sym_writer
            .add_symlink("qdx", "/bin/sh", SimpleFileOptions::default())
            .unwrap();
        let sym_bytes = sym_writer.finish().unwrap().into_inner();
        fs::write(&symlink_zip, sym_bytes).unwrap();
        assert!(extract_expected_binary(&symlink_zip, &dest, "qdx").is_err());
    }
}
