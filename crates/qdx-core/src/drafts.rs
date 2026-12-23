use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{QdxError, Result};
use crate::policy::{QueryClassification, QueryHazard, QueryRiskLevel, classify_query};
use crate::profile::{ConnectionProfile, default_config_dir};
use crate::secret::write_private_file;

/// Maximum number of simultaneously pending drafts; `DraftStore::create` rejects new drafts
/// beyond this so an agent cannot grow `drafts.json` (and the human review queue) without bound.
pub const MAX_PENDING_DRAFTS: usize = 200;
/// Maximum size, in bytes, of a draft title.
pub const MAX_TITLE_BYTES: usize = 256;
/// Maximum size, in bytes, of a draft rationale.
pub const MAX_RATIONALE_BYTES: usize = 4096;
/// Maximum size, in bytes, of a draft query.
pub const MAX_QUERY_BYTES: usize = 65536;
/// Maximum number of named parameters in a draft.
pub const MAX_PARAMS: usize = 64;
/// Maximum combined size, in bytes, of all parameter names and values in a draft.
pub const MAX_PARAMS_TOTAL_BYTES: usize = 16384;
/// Maximum length, in bytes, of a draft parameter name.
pub const MAX_PARAM_NAME_BYTES: usize = 64;

/// Process-wide mutex serializing every `drafts.json` load -> modify -> save cycle so that
/// concurrent request handlers in this process can never interleave with operator edits.
fn manifest_mutex() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// RAII guard holding both the process-wide mutex and an exclusive OS lock on the
/// `<manifest>.lock` file, so the critical section also spans other `qdx` processes
/// (for example `qdx draft run` running while `qdx serve` handles agent requests).
struct ManifestLock {
    _process: MutexGuard<'static, ()>,
    _file: File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DraftStatus {
    Pending,
    Executed,
    Dismissed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryDraft {
    pub id: String,
    pub connection: String,
    pub title: String,
    pub query: String,
    #[serde(default)]
    pub params: BTreeMap<String, String>,
    pub rationale: String,
    pub risk: QueryRiskLevel,
    #[serde(default)]
    pub hazards: Vec<QueryHazard>,
    pub requires_typed_confirmation: bool,
    pub status: DraftStatus,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct CreateDraftRequest {
    pub title: String,
    pub query: String,
    pub params: BTreeMap<String, String>,
    pub rationale: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct DraftManifest {
    #[serde(default)]
    drafts: Vec<QueryDraft>,
}

/// Rejects drafts whose individual fields exceed the per-draft size limits.
fn validate_draft_sizes(req: &CreateDraftRequest) -> Result<()> {
    if req.title.len() > MAX_TITLE_BYTES {
        return Err(QdxError::Query(format!(
            "draft title must not exceed {MAX_TITLE_BYTES} bytes"
        )));
    }
    if req.rationale.len() > MAX_RATIONALE_BYTES {
        return Err(QdxError::Query(format!(
            "draft rationale must not exceed {MAX_RATIONALE_BYTES} bytes"
        )));
    }
    if req.query.len() > MAX_QUERY_BYTES {
        return Err(QdxError::Query(format!(
            "draft query must not exceed {MAX_QUERY_BYTES} bytes"
        )));
    }
    if req.params.len() > MAX_PARAMS {
        return Err(QdxError::Query(format!(
            "draft must not define more than {MAX_PARAMS} parameters"
        )));
    }
    let params_bytes: usize = req.params.iter().map(|(k, v)| k.len() + v.len()).sum();
    if params_bytes > MAX_PARAMS_TOTAL_BYTES {
        return Err(QdxError::Query(format!(
            "draft parameters must not exceed {MAX_PARAMS_TOTAL_BYTES} bytes in total"
        )));
    }
    Ok(())
}

/// Returns `true` when `name` is a plain parameter identifier: an ASCII letter or `_`
/// followed by up to [`MAX_PARAM_NAME_BYTES`] `- 1` further ASCII letters, digits or `_`.
/// Parameter names are agent-supplied and printed by the operator's confirmation prompt, so
/// anything else (control characters, markup, non-ASCII text) is rejected outright.
#[must_use]
fn is_valid_param_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some((first, rest)) = bytes.split_first() else {
        return false;
    };
    bytes.len() <= MAX_PARAM_NAME_BYTES
        && (first.is_ascii_alphabetic() || *first == b'_')
        && rest.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Rejects drafts whose parameter names are not plain identifiers. The rejected name is not
/// echoed: it is untrusted input that may itself contain terminal control sequences.
fn validate_param_names(req: &CreateDraftRequest) -> Result<()> {
    if req.params.keys().any(|name| !is_valid_param_name(name)) {
        return Err(QdxError::Query(format!(
            "draft parameter names must match [A-Za-z_][A-Za-z0-9_]* and be at most \
             {MAX_PARAM_NAME_BYTES} characters long"
        )));
    }
    Ok(())
}

/// Persistent local store of agent-created `draft_query` items (`<config_dir>/drafts.json`).
/// MCP agents can add drafts for human inspection, but never execute them.
pub struct DraftStore {
    path: PathBuf,
    lock_path: PathBuf,
}

impl DraftStore {
    pub fn default_store() -> Result<Self> {
        Ok(Self::with_dir(&default_config_dir()?))
    }

    #[must_use]
    pub fn with_dir(dir: &Path) -> Self {
        Self {
            path: dir.join("drafts.json"),
            lock_path: dir.join("drafts.json.lock"),
        }
    }

    pub fn list(&self, pending_only: bool) -> Result<Vec<QueryDraft>> {
        let manifest = self.load_manifest()?;
        Ok(manifest
            .drafts
            .into_iter()
            .filter(|d| !pending_only || d.status == DraftStatus::Pending)
            .collect())
    }

    pub fn get(&self, id: &str) -> Result<QueryDraft> {
        let manifest = self.load_manifest()?;
        manifest
            .drafts
            .into_iter()
            .find(|d| d.id == id)
            .ok_or_else(|| QdxError::Config(format!("draft '{id}' not found")))
    }

    pub fn create(
        &self,
        profile: &ConnectionProfile,
        req: CreateDraftRequest,
    ) -> Result<QueryDraft> {
        if req.title.trim().is_empty() {
            return Err(QdxError::Query("draft title must not be empty".into()));
        }
        if req.query.trim().is_empty() {
            return Err(QdxError::Query("draft query must not be empty".into()));
        }
        validate_draft_sizes(&req)?;
        validate_param_names(&req)?;

        let _lock = self.lock_manifest()?;
        let mut manifest = self.load_manifest()?;
        let pending = manifest
            .drafts
            .iter()
            .filter(|d| d.status == DraftStatus::Pending)
            .count();
        if pending >= MAX_PENDING_DRAFTS {
            return Err(QdxError::Query(format!(
                "pending draft limit of {MAX_PENDING_DRAFTS} reached; execute or dismiss existing drafts first"
            )));
        }

        let classification: QueryClassification =
            classify_query(profile.driver, &req.query, profile.env);
        let now = Utc::now();
        let short_id = Uuid::new_v4().simple().to_string();
        let id = format!("draft-{}", &short_id[..8]);

        let draft = QueryDraft {
            id,
            connection: profile.name.clone(),
            title: req.title.trim().to_string(),
            query: req.query,
            params: req.params,
            rationale: req.rationale.trim().to_string(),
            risk: classification.risk,
            hazards: classification.hazards,
            requires_typed_confirmation: classification.requires_typed_confirmation,
            status: DraftStatus::Pending,
            created_at: now,
            updated_at: now,
        };

        manifest.drafts.push(draft.clone());
        self.save_manifest(&manifest)?;
        Ok(draft)
    }

    pub fn set_status(&self, id: &str, status: DraftStatus) -> Result<QueryDraft> {
        let _lock = self.lock_manifest()?;
        let mut manifest = self.load_manifest()?;
        let draft = manifest
            .drafts
            .iter_mut()
            .find(|d| d.id == id)
            .ok_or_else(|| QdxError::Config(format!("draft '{id}' not found")))?;
        draft.status = status;
        draft.updated_at = Utc::now();
        let updated = draft.clone();
        self.save_manifest(&manifest)?;
        Ok(updated)
    }

    /// Acquires the process-wide mutex and an exclusive OS lock on `<manifest>.lock`; both are
    /// released when the returned guard is dropped. Fails closed: without the cross-process
    /// lock a concurrent `create` could save a stale copy over an `Executed`/`Dismissed` mark.
    fn lock_manifest(&self) -> Result<ManifestLock> {
        let process = manifest_mutex()
            .lock()
            .map_err(|_| QdxError::Config("draft manifest lock poisoned".into()))?;
        // The config directory is created lazily by the first manifest write, so the very
        // first mutation may still have to create it for the lock file.
        if let Some(parent) = self.lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .open(&self.lock_path)?;
        file.lock().map_err(|err| {
            QdxError::Config(format!(
                "failed to lock '{}': {err}",
                self.lock_path.display()
            ))
        })?;
        Ok(ManifestLock {
            _process: process,
            _file: file,
        })
    }

    fn load_manifest(&self) -> Result<DraftManifest> {
        if !self.path.exists() {
            return Ok(DraftManifest::default());
        }
        let raw = fs::read_to_string(&self.path)?;
        serde_json::from_str(&raw).map_err(|err| QdxError::Config(err.to_string()))
    }

    fn save_manifest(&self, manifest: &DraftManifest) -> Result<()> {
        let bytes =
            serde_json::to_vec_pretty(manifest).map_err(|err| QdxError::Config(err.to_string()))?;
        write_private_file(&self.path, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{DriverKind, EnvironmentTag, TlsMode};
    use tempfile::TempDir;

    fn sample_profile() -> ConnectionProfile {
        let now = Utc::now();
        ConnectionProfile {
            name: "prod-pg".into(),
            driver: DriverKind::Postgres,
            env: EnvironmentTag::Prod,
            readonly: true,
            show_all_databases: false,
            host: "db.example.com".into(),
            port: Some(5432),
            database: Some("app".into()),
            username: Some("ro".into()),
            tls_mode: TlsMode::Require,
            secret_key: "key".into(),
            remote: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn creates_and_updates_draft_with_hazard_classification() {
        let dir = TempDir::new().unwrap();
        let store = DraftStore::with_dir(dir.path());
        let profile = sample_profile();

        let draft = store
            .create(
                &profile,
                CreateDraftRequest {
                    title: "Purge old logs".into(),
                    query: "DELETE FROM logs".into(),
                    params: BTreeMap::new(),
                    rationale: "Agent proposes cleanup".into(),
                },
            )
            .unwrap();

        assert_eq!(draft.risk, QueryRiskLevel::Destructive);
        assert!(draft.requires_typed_confirmation);
        assert_eq!(draft.status, DraftStatus::Pending);
        assert_eq!(store.list(true).unwrap().len(), 1);

        store.set_status(&draft.id, DraftStatus::Executed).unwrap();
        assert!(store.list(true).unwrap().is_empty());
        assert_eq!(store.list(false).unwrap().len(), 1);
    }

    fn draft_request(
        title: String,
        query: String,
        rationale: String,
        params: BTreeMap<String, String>,
    ) -> CreateDraftRequest {
        CreateDraftRequest {
            title,
            query,
            rationale,
            params,
        }
    }

    fn minimal_request() -> CreateDraftRequest {
        draft_request(
            "Look up orders".into(),
            "SELECT * FROM orders".into(),
            String::new(),
            BTreeMap::new(),
        )
    }

    #[test]
    fn rejects_oversized_draft_fields() {
        let dir = TempDir::new().unwrap();
        let store = DraftStore::with_dir(dir.path());
        let profile = sample_profile();

        let oversized = [
            draft_request(
                "x".repeat(MAX_TITLE_BYTES + 1),
                "SELECT 1".into(),
                String::new(),
                BTreeMap::new(),
            ),
            draft_request(
                "fine".into(),
                "x".repeat(MAX_QUERY_BYTES + 1),
                String::new(),
                BTreeMap::new(),
            ),
            draft_request(
                "fine".into(),
                "SELECT 1".into(),
                "r".repeat(MAX_RATIONALE_BYTES + 1),
                BTreeMap::new(),
            ),
            draft_request(
                "fine".into(),
                "SELECT 1".into(),
                String::new(),
                (0..=MAX_PARAMS)
                    .map(|i| (format!("p{i}"), "v".to_string()))
                    .collect(),
            ),
            draft_request(
                "fine".into(),
                "SELECT 1".into(),
                String::new(),
                BTreeMap::from([("k".to_string(), "v".repeat(MAX_PARAMS_TOTAL_BYTES + 1))]),
            ),
        ];
        for req in oversized {
            assert!(matches!(store.create(&profile, req), Err(QdxError::Query(_))));
        }
        assert!(store.list(false).unwrap().is_empty());

        // Exactly at every limit the draft is accepted.
        let boundary = draft_request(
            "x".repeat(MAX_TITLE_BYTES),
            format!("SELECT '{}'", "a".repeat(MAX_QUERY_BYTES - 9)),
            "r".repeat(MAX_RATIONALE_BYTES),
            BTreeMap::from([(
                "k".repeat(MAX_PARAM_NAME_BYTES),
                "v".repeat(MAX_PARAMS_TOTAL_BYTES - MAX_PARAM_NAME_BYTES),
            )]),
        );
        store.create(&profile, boundary).unwrap();
        assert_eq!(store.list(true).unwrap().len(), 1);
    }

    #[test]
    fn rejects_parameter_names_that_are_not_plain_identifiers() {
        let dir = TempDir::new().unwrap();
        let store = DraftStore::with_dir(dir.path());
        let profile = sample_profile();

        let mut rejected: Vec<String> = [
            "",
            "1abc",
            "user-id",
            "user id",
            "a.b",
            "a:b",
            "a$b",
            "a'b",
            "a\"b",
            "a;b",
            "a=b",
            "a,b",
            "a(b)",
            "a[b]",
            "a{b}",
            "a\\b",
            "a\nb",
            "a\tb",
            // The forgery from the audit: a cursor-up / erase-line sequence in the name.
            "\u{1b}[3A\u{1b}[2K DELETE FROM users",
            // OSC 52 clipboard write and an OSC 8 hyperlink.
            "\u{1b}]52;c;Zm9v\u{7}total",
            "\u{1b}]8;;https://evil.example\u{7}x",
            "pässword",
            "a\u{0}b",
        ]
        .map(str::to_string)
        .to_vec();
        rejected.push("a".repeat(MAX_PARAM_NAME_BYTES + 1));
        for name in rejected {
            let req = draft_request(
                "Look up orders".into(),
                "SELECT * FROM orders WHERE id = {p}".into(),
                String::new(),
                BTreeMap::from([(name.clone(), "7".to_string())]),
            );
            let err = store
                .create(&profile, req)
                .err()
                .unwrap_or_else(|| panic!("parameter name {name:?} must be rejected"));
            assert!(matches!(err, QdxError::Query(ref msg) if msg.contains("parameter names")));
            // The untrusted name is never echoed back through the error.
            if !name.trim().is_empty() {
                assert!(!err.to_string().contains(name.trim()), "{err}");
            }
        }
        assert!(store.list(false).unwrap().is_empty());

        // Plain identifiers are accepted, including one at the maximum length.
        let accepted: Vec<String> = ["a", "_", "_x9", "UserId"]
            .map(str::to_string)
            .into_iter()
            .chain(["Z".repeat(MAX_PARAM_NAME_BYTES)])
            .collect();
        store
            .create(
                &profile,
                draft_request(
                    "Look up orders".into(),
                    "SELECT * FROM orders WHERE id = {a}".into(),
                    String::new(),
                    accepted.into_iter().map(|n| (n, "7".to_string())).collect(),
                ),
            )
            .unwrap();
        assert_eq!(store.list(true).unwrap().len(), 1);
    }

    #[test]
    fn manifest_lock_is_exclusive_while_held_and_released_on_drop() {
        let dir = TempDir::new().unwrap();
        let store = DraftStore::with_dir(dir.path());

        let guard = store.lock_manifest().unwrap();
        assert!(store.lock_path.exists());

        // A second handle on the lock file (what another process would open) is blocked.
        let other = OpenOptions::new()
            .create(true)
            .write(true)
            .open(&store.lock_path)
            .unwrap();
        assert!(other.try_lock().is_err());

        drop(guard);
        assert!(other.try_lock().is_ok());
    }

    #[test]
    fn mutators_wait_for_the_cross_process_lock() {
        let dir = TempDir::new().unwrap();
        let manifest_dir = dir.path().to_path_buf();
        let store = DraftStore::with_dir(&manifest_dir);
        assert!(!store.lock_path.exists());

        let created = store.create(&sample_profile(), minimal_request()).unwrap();
        assert!(store.lock_path.exists());
        let draft_id = created.id;

        // Emulate another process holding `<manifest>.lock`: a mutator must block until the
        // lock is released instead of racing the external writer.
        let held = OpenOptions::new()
            .create(true)
            .write(true)
            .open(&store.lock_path)
            .unwrap();
        held.lock().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned_dir = manifest_dir.clone();
        let mutator_id = draft_id.clone();
        let mutator = std::thread::spawn(move || {
            tx.send(()).unwrap();
            DraftStore::with_dir(&spawned_dir).set_status(&mutator_id, DraftStatus::Executed)
        });
        rx.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let finished_while_locked = mutator.is_finished();

        let (tx, rx) = std::sync::mpsc::channel();
        let creator_dir = manifest_dir.clone();
        let creator = std::thread::spawn(move || {
            tx.send(()).unwrap();
            DraftStore::with_dir(&creator_dir).create(&sample_profile(), minimal_request())
        });
        rx.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let creator_finished_while_locked = creator.is_finished();

        drop(held);
        mutator.join().unwrap().unwrap();
        creator.join().unwrap().unwrap();

        assert!(!finished_while_locked);
        assert!(!creator_finished_while_locked);
        assert_eq!(store.get(&draft_id).unwrap().status, DraftStatus::Executed);
        assert_eq!(store.list(false).unwrap().len(), 2);
    }

    #[test]
    fn concurrent_mutators_never_lose_an_update() {
        let dir = TempDir::new().unwrap();
        let manifest_dir = dir.path().to_path_buf();
        let store = DraftStore::with_dir(&manifest_dir);
        let draft_id = store.create(&sample_profile(), minimal_request()).unwrap().id;

        // Agent `create` calls race the operator's `Executed` mark on the same manifest.
        let marker = DraftStore::with_dir(&manifest_dir);
        let mark_id = draft_id.clone();
        let mark = std::thread::spawn(move || {
            marker.set_status(&mark_id, DraftStatus::Executed).unwrap()
        });
        let creators: Vec<_> = (0..16)
            .map(|i| {
                let manifest_dir = manifest_dir.clone();
                std::thread::spawn(move || {
                    DraftStore::with_dir(&manifest_dir)
                        .create(
                            &sample_profile(),
                            draft_request(
                                format!("Draft {i}"),
                                "SELECT 1".into(),
                                String::new(),
                                BTreeMap::new(),
                            ),
                        )
                        .unwrap()
                })
            })
            .collect();
        mark.join().unwrap();
        for creator in creators {
            creator.join().unwrap();
        }

        // Every draft was persisted, and none of them reverted the operator's mark.
        assert_eq!(store.list(false).unwrap().len(), 17);
        assert_eq!(store.get(&draft_id).unwrap().status, DraftStatus::Executed);
    }

    #[test]
    fn caps_pending_drafts_at_max() {
        let dir = TempDir::new().unwrap();
        let store = DraftStore::with_dir(dir.path());
        let profile = sample_profile();

        for i in 0..MAX_PENDING_DRAFTS {
            store
                .create(
                    &profile,
                    draft_request(
                        format!("Draft {i}"),
                        "SELECT 1".into(),
                        String::new(),
                        BTreeMap::new(),
                    ),
                )
                .unwrap();
        }
        assert_eq!(store.list(true).unwrap().len(), MAX_PENDING_DRAFTS);

        let err = store.create(&profile, minimal_request()).unwrap_err();
        assert!(
            matches!(err, QdxError::Query(ref msg) if msg.contains("pending draft limit"))
        );
        assert_eq!(store.list(false).unwrap().len(), MAX_PENDING_DRAFTS);

        // Resolving one draft frees exactly one slot.
        let oldest = store.list(true).unwrap().remove(0);
        store.set_status(&oldest.id, DraftStatus::Dismissed).unwrap();
        store.create(&profile, minimal_request()).unwrap();
        assert!(matches!(
            store.create(&profile, minimal_request()),
            Err(QdxError::Query(_))
        ));
        assert_eq!(store.list(true).unwrap().len(), MAX_PENDING_DRAFTS);
    }
}
