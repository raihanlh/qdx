use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{QdxError, Result};
use crate::profile::{DriverKind, default_config_dir};
use crate::secret::write_private_file;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedQuery {
    pub id: String,
    pub title: String,
    pub connection: Option<String>,
    pub driver: DriverKind,
    pub query: String,
    #[serde(default)]
    pub default_params: BTreeMap<String, String>,
    pub notes: Option<String>,
    #[serde(default)]
    pub private_notes: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct SaveQueryRequest {
    pub title: String,
    pub connection: Option<String>,
    pub driver: DriverKind,
    pub query: String,
    pub default_params: BTreeMap<String, String>,
    pub notes: Option<String>,
    pub private_notes: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct SavedQueryManifest {
    #[serde(default)]
    queries: Vec<SavedQuery>,
}

/// Persistent store for user-saved query snippets & named parameter templates
/// (`<config_dir>/saved_queries.json`).
pub struct SavedQueryStore {
    path: PathBuf,
}

impl SavedQueryStore {
    pub fn default_store() -> Result<Self> {
        Ok(Self::with_dir(&default_config_dir()?))
    }

    #[must_use]
    pub fn with_dir(dir: &Path) -> Self {
        Self {
            path: dir.join("saved_queries.json"),
        }
    }

    pub fn list(&self) -> Result<Vec<SavedQuery>> {
        Ok(self.load_manifest()?.queries)
    }

    /// Lists saved queries for MCP callers, omitting `notes` whenever `private_notes` is set.
    pub fn list_for_mcp(&self, connection_filter: Option<&str>) -> Result<Vec<SavedQuery>> {
        let queries = self.load_manifest()?.queries;
        Ok(queries
            .into_iter()
            .filter(|q| {
                connection_filter.is_none_or(|c| q.connection.as_deref().is_none_or(|qc| qc == c))
            })
            .map(|mut q| {
                if q.private_notes {
                    q.notes = None;
                }
                q
            })
            .collect())
    }

    pub fn save_new(&self, req: SaveQueryRequest) -> Result<SavedQuery> {
        if req.title.trim().is_empty() || req.query.trim().is_empty() {
            return Err(QdxError::Config(
                "saved query requires non-empty title and query".into(),
            ));
        }

        let now = Utc::now();
        let entry = SavedQuery {
            id: format!("sq-{}", &Uuid::new_v4().simple().to_string()[..8]),
            title: req.title.trim().to_string(),
            connection: req.connection,
            driver: req.driver,
            query: req.query,
            default_params: req.default_params,
            notes: req.notes,
            private_notes: req.private_notes,
            created_at: now,
            updated_at: now,
        };

        let mut manifest = self.load_manifest()?;
        manifest.queries.push(entry.clone());
        self.save_manifest(&manifest)?;
        Ok(entry)
    }

    pub fn remove(&self, id: &str) -> Result<bool> {
        let mut manifest = self.load_manifest()?;
        let before = manifest.queries.len();
        manifest.queries.retain(|q| q.id != id);
        let removed = manifest.queries.len() != before;
        if removed {
            self.save_manifest(&manifest)?;
        }
        Ok(removed)
    }

    fn load_manifest(&self) -> Result<SavedQueryManifest> {
        if !self.path.exists() {
            return Ok(SavedQueryManifest::default());
        }
        let raw = fs::read_to_string(&self.path)?;
        serde_json::from_str(&raw).map_err(|err| QdxError::Config(err.to_string()))
    }

    fn save_manifest(&self, manifest: &SavedQueryManifest) -> Result<()> {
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
    fn mcp_listing_strips_private_notes() {
        let dir = TempDir::new().unwrap();
        let store = SavedQueryStore::with_dir(dir.path());
        store
            .save_new(SaveQueryRequest {
                title: "Active users".into(),
                connection: Some("local-pg".into()),
                driver: DriverKind::Postgres,
                query: "SELECT * FROM users WHERE tenant_id = :tid".into(),
                default_params: BTreeMap::from([("tid".into(), "1".into())]),
                notes: Some("Internal audit note".into()),
                private_notes: true,
            })
            .unwrap();
        store
            .save_new(SaveQueryRequest {
                title: "Orders".into(),
                connection: Some("local-pg".into()),
                driver: DriverKind::Postgres,
                query: "SELECT * FROM orders LIMIT 10".into(),
                default_params: BTreeMap::new(),
                notes: Some("Public note".into()),
                private_notes: false,
            })
            .unwrap();

        let mcp_items = store.list_for_mcp(Some("local-pg")).unwrap();
        assert_eq!(mcp_items.len(), 2);
        assert!(mcp_items[0].notes.is_none());
        assert_eq!(mcp_items[1].notes.as_deref(), Some("Public note"));
    }
}
