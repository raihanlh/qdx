use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{QdxError, Result};
use crate::policy::{QueryClassification, QueryHazard, QueryRiskLevel, classify_query};
use crate::profile::{ConnectionProfile, default_config_dir};
use crate::secret::write_private_file;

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

/// Persistent local store of agent-created `draft_query` items (`<config_dir>/drafts.json`).
/// MCP agents can add drafts for human inspection, but never execute them.
pub struct DraftStore {
    path: PathBuf,
}

impl DraftStore {
    pub fn default_store() -> Result<Self> {
        Ok(Self::with_dir(&default_config_dir()?))
    }

    #[must_use]
    pub fn with_dir(dir: &Path) -> Self {
        Self {
            path: dir.join("drafts.json"),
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

        let mut manifest = self.load_manifest()?;
        manifest.drafts.push(draft.clone());
        self.save_manifest(&manifest)?;
        Ok(draft)
    }

    pub fn set_status(&self, id: &str, status: DraftStatus) -> Result<QueryDraft> {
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
}
