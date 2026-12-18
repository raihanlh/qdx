use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{QdxError, Result};
use crate::profile::{DriverKind, default_config_dir};
use crate::secret::write_private_file;

const MAX_HISTORY_ENTRIES: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryHistoryRecord {
    pub id: String,
    pub connection: String,
    pub driver: DriverKind,
    pub query: String,
    pub row_count: usize,
    pub elapsed_ms: u64,
    pub executed_at: DateTime<Utc>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct HistoryManifest {
    #[serde(default)]
    entries: Vec<QueryHistoryRecord>,
}

/// Persistent recent query execution history shared across GUI/CLI and readable by MCP
/// (`<config_dir>/history.json`).
pub struct HistoryStore {
    path: PathBuf,
}

impl HistoryStore {
    pub fn default_store() -> Result<Self> {
        Ok(Self::with_dir(&default_config_dir()?))
    }

    #[must_use]
    pub fn with_dir(dir: &Path) -> Self {
        Self {
            path: dir.join("history.json"),
        }
    }

    pub fn record(
        &self,
        connection: impl Into<String>,
        driver: DriverKind,
        query: impl Into<String>,
        row_count: usize,
        elapsed_ms: u64,
    ) -> Result<()> {
        let mut manifest = self.load_manifest()?;
        manifest.entries.push(QueryHistoryRecord {
            id: Uuid::new_v4().simple().to_string(),
            connection: connection.into(),
            driver,
            query: query.into(),
            row_count,
            elapsed_ms,
            executed_at: Utc::now(),
        });
        if manifest.entries.len() > MAX_HISTORY_ENTRIES {
            let drain = manifest.entries.len() - MAX_HISTORY_ENTRIES;
            manifest.entries.drain(0..drain);
        }
        self.save_manifest(&manifest)
    }

    pub fn list_recent(
        &self,
        connection: Option<&str>,
        limit: usize,
    ) -> Result<Vec<QueryHistoryRecord>> {
        let cap = limit.clamp(1, MAX_HISTORY_ENTRIES);
        let manifest = self.load_manifest()?;
        Ok(manifest
            .entries
            .into_iter()
            .rev()
            .filter(|e| connection.is_none_or(|c| e.connection == c))
            .take(cap)
            .collect())
    }

    fn load_manifest(&self) -> Result<HistoryManifest> {
        if !self.path.exists() {
            return Ok(HistoryManifest::default());
        }
        let raw = fs::read_to_string(&self.path)?;
        serde_json::from_str(&raw).map_err(|err| QdxError::Config(err.to_string()))
    }

    fn save_manifest(&self, manifest: &HistoryManifest) -> Result<()> {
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
    fn records_and_filters_recent_history() {
        let dir = TempDir::new().unwrap();
        let store = HistoryStore::with_dir(dir.path());
        store
            .record("local-pg", DriverKind::Postgres, "SELECT 1", 1, 4)
            .unwrap();
        store
            .record(
                "local-mongo",
                DriverKind::Mongo,
                r#"{"find":"orders"}"#,
                3,
                7,
            )
            .unwrap();

        let pg = store.list_recent(Some("local-pg"), 10).unwrap();
        assert_eq!(pg.len(), 1);
        assert_eq!(pg[0].query, "SELECT 1");

        let all = store.list_recent(None, 10).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].connection, "local-mongo");
    }
}
