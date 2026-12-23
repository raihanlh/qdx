use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{QdxError, Result};
use crate::profile::default_config_dir;
use crate::secret::write_private_file;

const MAX_ACTIVITY_ENTRIES: usize = 200;
/// Maximum length, in characters, of a recorded tool name.
const MAX_TOOL_CHARS: usize = 128;
/// Maximum length, in characters, of a recorded connection or target name.
const MAX_TARGET_CHARS: usize = 256;
/// Maximum length, in characters, of a recorded note (for example an error message).
const MAX_NOTE_CHARS: usize = 1024;

/// Process-wide mutex serializing every `mcp_activity.json` load -> modify -> save cycle so
/// that concurrent request handlers in this process can never overwrite each other's entry.
fn manifest_mutex() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// RAII guard holding both the process-wide mutex and an exclusive OS lock on the
/// `<manifest>.lock` file, so the critical section also spans other `qdx` processes
/// (for example `qdx serve` running alongside a remote API server).
struct ManifestLock {
    _process: MutexGuard<'static, ()>,
    _file: File,
}

/// Returns the first `max_chars` Unicode scalar values of `text`, never splitting one.
fn truncate_chars(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpActivityEntry {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub tool: String,
    pub target: Option<String>,
    pub ok: bool,
    pub latency_ms: u64,
    pub note: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct ActivityManifest {
    #[serde(default)]
    entries: Vec<McpActivityEntry>,
}

/// Persistent log of sanitized MCP tool invocations (`<config_dir>/mcp_activity.json`).
pub struct ActivityLogStore {
    path: PathBuf,
    lock_path: PathBuf,
}

impl ActivityLogStore {
    pub fn default_store() -> Result<Self> {
        Ok(Self::with_dir(&default_config_dir()?))
    }

    #[must_use]
    pub fn with_dir(dir: &Path) -> Self {
        Self {
            path: dir.join("mcp_activity.json"),
            lock_path: dir.join("mcp_activity.json.lock"),
        }
    }

    /// Appends one invocation. Every field comes from the caller (`tool`, `connection`, error
    /// text), so a blank tool name is dropped and each field is truncated to a fixed length
    /// before it can reach disk. The load -> push -> save cycle runs under the manifest lock,
    /// so concurrent callers never replace each other's entry.
    pub fn record(
        &self,
        tool: impl Into<String>,
        target: Option<String>,
        ok: bool,
        latency_ms: u64,
        note: Option<String>,
    ) -> Result<()> {
        let tool = tool.into();
        let tool = tool.trim();
        if tool.is_empty() {
            return Ok(());
        }
        let entry = McpActivityEntry {
            id: Uuid::new_v4().simple().to_string(),
            timestamp: Utc::now(),
            tool: truncate_chars(tool, MAX_TOOL_CHARS),
            target: target.map(|t| truncate_chars(&t, MAX_TARGET_CHARS)),
            ok,
            latency_ms,
            note: note.map(|n| truncate_chars(&n, MAX_NOTE_CHARS)),
        };

        let _lock = self.lock_manifest()?;
        let mut manifest = self.load_manifest()?;
        manifest.entries.push(entry);
        if manifest.entries.len() > MAX_ACTIVITY_ENTRIES {
            let drain = manifest.entries.len() - MAX_ACTIVITY_ENTRIES;
            manifest.entries.drain(0..drain);
        }
        self.save_manifest(&manifest)
    }

    pub fn list_recent(&self, limit: usize) -> Result<Vec<McpActivityEntry>> {
        let cap = limit.clamp(1, MAX_ACTIVITY_ENTRIES);
        let manifest = self.load_manifest()?;
        Ok(manifest.entries.into_iter().rev().take(cap).collect())
    }

    /// Acquires the process-wide mutex and an exclusive OS lock on `<manifest>.lock`; both are
    /// released when the returned guard is dropped. Fails closed: without the cross-process
    /// lock a concurrent writer could silently replace an entry of the audit trail.
    fn lock_manifest(&self) -> Result<ManifestLock> {
        let process = manifest_mutex()
            .lock()
            .map_err(|_| QdxError::Config("activity manifest lock poisoned".into()))?;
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

    fn load_manifest(&self) -> Result<ActivityManifest> {
        if !self.path.exists() {
            return Ok(ActivityManifest::default());
        }
        let raw = fs::read_to_string(&self.path)?;
        serde_json::from_str(&raw).map_err(|err| QdxError::Config(err.to_string()))
    }

    fn save_manifest(&self, manifest: &ActivityManifest) -> Result<()> {
        let bytes =
            serde_json::to_vec_pretty(manifest).map_err(|err| QdxError::Config(err.to_string()))?;
        write_private_file(&self.path, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn records_and_lists_mcp_activity() {
        let dir = TempDir::new().unwrap();
        let store = ActivityLogStore::with_dir(dir.path());
        store
            .record("run_query", Some("local-pg".into()), true, 12, None)
            .unwrap();
        let entries = store.list_recent(20).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].tool, "run_query");
        assert!(entries[0].ok);
    }

    #[test]
    fn drops_blank_tool_names_and_bounds_every_field() {
        let dir = TempDir::new().unwrap();
        let store = ActivityLogStore::with_dir(dir.path());

        // A blank tool name is ignored without touching the log at all.
        for blank in ["", "   ", "\t\n"] {
            store
                .record(blank, Some("local-pg".into()), true, 1, None)
                .unwrap();
        }
        assert!(store.list_recent(20).unwrap().is_empty());
        assert!(!store.path.exists());

        store
            .record(
                format!(" run_query {}", "x".repeat(200)),
                Some("c".repeat(1000)),
                false,
                3,
                Some("n".repeat(5000)),
            )
            .unwrap();
        let entries = store.list_recent(20).unwrap();
        assert_eq!(entries.len(), 1);
        // The name is trimmed, then cut to the limit ...
        assert_eq!(entries[0].tool, format!("run_query {}", "x".repeat(118)));
        // ... and the caller-supplied target and note are cut to theirs.
        assert_eq!(entries[0].target, Some("c".repeat(MAX_TARGET_CHARS)));
        assert_eq!(entries[0].note, Some("n".repeat(MAX_NOTE_CHARS)));
        assert!(!entries[0].ok);
    }

    #[test]
    fn truncation_respects_utf8_char_boundaries() {
        let dir = TempDir::new().unwrap();
        let store = ActivityLogStore::with_dir(dir.path());

        store
            .record(
                // Two-byte characters: a byte-based cut would split the 128th one.
                "é".repeat(300),
                Some(format!("{}😀{}", "t".repeat(255), "z".repeat(10))),
                true,
                1,
                Some(format!("{}🦀{}", "n".repeat(1023), "tail")),
            )
            .unwrap();
        let entries = store.list_recent(20).unwrap();
        assert_eq!(entries[0].tool.chars().count(), MAX_TOOL_CHARS);
        assert!(entries[0].tool.chars().all(|c| c == 'é'));
        // A multi-byte character that fits within the limit is kept whole.
        assert_eq!(
            entries[0].target,
            Some(format!("{}😀", "t".repeat(MAX_TARGET_CHARS - 1)))
        );
        assert_eq!(
            entries[0].note,
            Some(format!("{}🦀", "n".repeat(MAX_NOTE_CHARS - 1)))
        );

        // Nothing is touched below the limits.
        store
            .record(
                "run_query",
                Some("local-pg".into()),
                true,
                1,
                Some("key:laptop-dev".into()),
            )
            .unwrap();
        let entries = store.list_recent(20).unwrap();
        assert_eq!(entries[0].tool, "run_query");
        assert_eq!(entries[0].target.as_deref(), Some("local-pg"));
        assert_eq!(entries[0].note.as_deref(), Some("key:laptop-dev"));
    }

    #[test]
    fn manifest_lock_is_exclusive_while_held_and_released_on_drop() {
        let dir = TempDir::new().unwrap();
        let store = ActivityLogStore::with_dir(dir.path());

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
    fn record_waits_for_the_cross_process_lock() {
        let dir = TempDir::new().unwrap();
        let log_dir = dir.path().to_path_buf();
        let store = ActivityLogStore::with_dir(&log_dir);
        store
            .record("run_query", Some("local-pg".into()), true, 1, None)
            .unwrap();
        assert!(store.lock_path.exists());

        // Emulate another process holding `<manifest>.lock`: `record` must block until the
        // lock is released instead of racing the external writer.
        let held = OpenOptions::new()
            .create(true)
            .write(true)
            .open(&store.lock_path)
            .unwrap();
        held.lock().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let writer_dir = log_dir.clone();
        let writer = std::thread::spawn(move || {
            tx.send(()).unwrap();
            ActivityLogStore::with_dir(&writer_dir).record("list_tables", None, true, 1, None)
        });
        rx.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let finished_while_locked = writer.is_finished();
        drop(held);
        writer.join().unwrap().unwrap();

        assert!(!finished_while_locked);
        let entries = store.list_recent(20).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].tool, "list_tables");
        assert_eq!(entries[1].tool, "run_query");
    }

    #[test]
    fn concurrent_records_are_all_persisted() {
        let dir = TempDir::new().unwrap();
        let log_dir = dir.path().to_path_buf();
        let store = ActivityLogStore::with_dir(&log_dir);

        let recorders: Vec<_> = (0..8)
            .map(|i| {
                let log_dir = log_dir.clone();
                std::thread::spawn(move || {
                    let store = ActivityLogStore::with_dir(&log_dir);
                    for _ in 0..20 {
                        store
                            .record("run_query", Some(format!("conn-{i}")), true, 1, None)
                            .unwrap();
                    }
                })
            })
            .collect();
        for recorder in recorders {
            recorder.join().unwrap();
        }

        // Last-writer-wins would have kept only a fraction of the 160 entries.
        let entries = store.list_recent(MAX_ACTIVITY_ENTRIES).unwrap();
        assert_eq!(entries.len(), 160);
    }

    #[test]
    fn first_record_creates_a_missing_config_directory() {
        let dir = TempDir::new().unwrap();
        let store = ActivityLogStore::with_dir(&dir.path().join("nested/qdx"));

        store
            .record("run_query", Some("local-pg".into()), true, 1, None)
            .unwrap();
        assert_eq!(store.list_recent(20).unwrap().len(), 1);
    }
}
