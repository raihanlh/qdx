use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{QdxError, Result};
use crate::profile::default_config_dir;
use crate::secret::write_private_file;

const MAX_ACTIVITY_ENTRIES: usize = 200;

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
}

impl ActivityLogStore {
    pub fn default_store() -> Result<Self> {
        Ok(Self::with_dir(&default_config_dir()?))
    }

    #[must_use]
    pub fn with_dir(dir: &Path) -> Self {
        Self {
            path: dir.join("mcp_activity.json"),
        }
    }

    pub fn record(
        &self,
        tool: impl Into<String>,
        target: Option<String>,
        ok: bool,
        latency_ms: u64,
        note: Option<String>,
    ) -> Result<()> {
        let mut manifest = self.load_manifest()?;
        manifest.entries.push(McpActivityEntry {
            id: Uuid::new_v4().simple().to_string(),
            timestamp: Utc::now(),
            tool: tool.into(),
            target,
            ok,
            latency_ms,
            note,
        });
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
}
