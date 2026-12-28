//! Unified import pipeline for qdx.
//!
//! This module provides seamless importers for:
//! - Postman Collection v2.0/v2.1 JSON, Environment JSON, Globals JSON, Bulk Data Export
//!   `.zip` archives, and the Postman API ([`postman`])
//! - pasted cURL commands ([`curl`])
//! - OpenAPI 3.0 / 3.1 JSON and YAML ([`openapi`])
//!
//! All importers produce collections/environments with secret values extracted into
//! canonical vault-key/`SecretString` pairs, never stored in plaintext inside the
//! [`CollectionTree`] or [`Environment`] models.

pub mod curl;
pub mod dotenv;
pub mod openapi;
pub mod postman;
pub mod postman_local;

pub use curl::{is_curl_command, parse_curl};
pub use dotenv::{is_dotenv_path, parse_dotenv_path, parse_dotenv_str};
pub use openapi::parse_openapi_str;
pub use postman::{
    fetch_postman_workspace_via_api, parse_postman_collection_json,
    parse_postman_environment_json, parse_postman_globals_json, parse_postman_path,
    parse_postman_zip, POSTMAN_API_BASE_URL,
};
pub use postman_local::{
    default_postman_app_dirs, default_postman_export_dirs, discover_postman_sources,
    is_leveldb_dir, parse_postman_leveldb_dir, DiscoveredPostmanSource, PostmanDiscoveryResult,
    PostmanSourceKind,
};

use std::collections::HashSet;

use qdx_core::SecretString;

use crate::model::{CollectionTree, Environment, ImportPreview};

/// Returns `true` when a canonical vault secret key belongs to a collection,
/// folder, request, or environment that was skipped during import conflict
/// resolution.
#[must_use]
pub fn secret_key_belongs_to_skipped(
    key: &str,
    skipped_collections: &HashSet<String>,
    skipped_folders: &HashSet<String>,
    skipped_requests: &HashSet<String>,
    skipped_envs: &HashSet<String>,
) -> bool {
    if let Some(rest) = key.strip_prefix("api:col:")
        && let Some((col_id, _)) = rest.split_once(':')
    {
        return skipped_collections.contains(col_id);
    }
    if let Some(rest) = key.strip_prefix("api:env:")
        && let Some((env_id, _)) = rest.split_once(':')
    {
        return skipped_envs.contains(env_id);
    }
    if let Some(rest) = key.strip_prefix("api:auth:collection:")
        && let Some((col_id, _)) = rest.split_once(':')
    {
        return skipped_collections.contains(col_id);
    }
    if let Some(rest) = key.strip_prefix("api:auth:folder:")
        && let Some((folder_id, _)) = rest.split_once(':')
    {
        return skipped_folders.contains(folder_id);
    }
    if let Some(rest) = key.strip_prefix("api:auth:request:")
        && let Some((req_id, _)) = rest.split_once(':')
    {
        return skipped_requests.contains(req_id);
    }
    false
}

/// The combined result of an import run: collections, environments, optional globals,
/// a preview summary, and the extracted secrets ready to be persisted into the vault.
#[derive(Debug, Default)]
pub struct ImportBundle {
    /// Imported collections with their folder and request trees.
    pub collections: Vec<CollectionTree>,
    /// Imported environments (Postman environment files).
    pub environments: Vec<Environment>,
    /// Imported globals (Postman globals file), when present.
    pub globals: Option<Environment>,
    /// Preview summary (counts, conflicts, compatibility warnings).
    pub preview: ImportPreview,
    /// Canonical vault keys and their secret values extracted during parsing. These are
    /// blanked inside the imported collections/environments and must only be persisted
    /// into `VaultSecretStore`.
    pub extracted_secrets: Vec<(String, SecretString)>,
}

/// Builds an [`ImportPreview`] for an import bundle.
///
/// Counts folders/requests/scripts and secret extractions, flags name conflicts against
/// the existing collection and environment names, and carries over the compatibility
/// warnings collected during parsing.
#[must_use]
pub fn build_preview(
    source_label: &str,
    bundle: &ImportBundle,
    existing_collections: &[String],
    existing_envs: &[String],
) -> ImportPreview {
    let mut conflicts = Vec::new();
    for collection in &bundle.collections {
        let name = &collection.collection.name;
        if existing_collections.iter().any(|existing| existing == name) {
            conflicts.push(format!("collection '{name}' already exists"));
        }
    }
    for environment in &bundle.environments {
        let name = &environment.name;
        if existing_envs.iter().any(|existing| existing == name) {
            conflicts.push(format!("environment '{name}' already exists"));
        }
    }
    if let Some(globals) = &bundle.globals
        && existing_envs.iter().any(|existing| existing == &globals.name)
    {
        conflicts.push(format!("environment '{}' already exists", globals.name));
    }

    let total_folders: usize = bundle
        .collections
        .iter()
        .map(|tree| tree.folders.len())
        .sum();
    let total_requests: usize = bundle
        .collections
        .iter()
        .map(|tree| tree.requests.len())
        .sum();
    let mut total_scripts = 0usize;
    for tree in &bundle.collections {
        total_scripts += count_scripts(&tree.collection.scripts);
        for folder in &tree.folders {
            total_scripts += count_scripts(&folder.scripts);
        }
        for request in &tree.requests {
            total_scripts += count_scripts(&request.scripts);
        }
    }

    ImportPreview {
        source_label: source_label.to_string(),
        collections: bundle
            .collections
            .iter()
            .map(|tree| tree.collection.name.clone())
            .collect(),
        environments: bundle.environments.iter().map(|env| env.name.clone()).collect(),
        has_globals: bundle.globals.is_some(),
        total_folders,
        total_requests,
        total_scripts,
        secret_count: bundle.extracted_secrets.len(),
        conflicts,
        compatibility_warnings: bundle.preview.compatibility_warnings.clone(),
    }
}

fn count_scripts(scripts: &crate::model::ScriptBlock) -> usize {
    usize::from(scripts.has_pre()) + usize::from(scripts.has_post())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a tiny bundle with one collection, one environment, and globals.
    fn sample_bundle() -> ImportBundle {
        use crate::model::{
            ApiRequestSpec, Collection, Folder, ScriptBlock,
        };
        use qdx_core::EnvironmentTag;

        let collection_tree = CollectionTree {
            collection: Collection {
                name: "Pets".into(),
                scripts: ScriptBlock {
                    pre_request: "console.log(1);".into(),
                    post_response: String::new(),
                },
                ..Collection::default()
            },
            folders: vec![Folder {
                name: "Authed".into(),
                scripts: ScriptBlock {
                    pre_request: String::new(),
                    post_response: "pm.test('x', () => true);".into(),
                },
                ..Folder::default()
            }],
            requests: vec![ApiRequestSpec {
                name: "Get pet".into(),
                scripts: ScriptBlock {
                    pre_request: "console.log(2);".into(),
                    post_response: "pm.test('y', () => true);".into(),
                },
                ..ApiRequestSpec::default()
            }],
        };
        ImportBundle {
            collections: vec![collection_tree],
            environments: vec![Environment {
                name: "Staging".into(),
                env_tag: EnvironmentTag::Staging,
                ..Environment::default()
            }],
            globals: Some(Environment {
                name: "Globals".into(),
                is_globals: true,
                ..Environment::default()
            }),
            preview: ImportPreview::default(),
            extracted_secrets: vec![(
                "api:col:c1:api_key".to_string(),
                SecretString::new("sk-1"),
            )],
        }
    }

    #[test]
    fn build_preview_counts_and_flags_conflicts() {
        let bundle = sample_bundle();
        let existing_collections =
            vec!["Pets".to_string(), "Other".to_string()];
        let existing_envs = vec!["Globals".to_string()];

        let preview = build_preview("Test source", &bundle, &existing_collections, &existing_envs);

        assert_eq!(preview.source_label, "Test source");
        assert_eq!(preview.collections, vec!["Pets".to_string()]);
        assert_eq!(preview.environments, vec!["Staging".to_string()]);
        assert!(preview.has_globals);
        assert_eq!(preview.total_folders, 1);
        assert_eq!(preview.total_requests, 1);
        // Collection pre-request, folder test script, request pre+test = 4 script blocks.
        assert_eq!(preview.total_scripts, 4);
        assert_eq!(preview.secret_count, 1);
        assert_eq!(
            preview.conflicts,
            vec![
                "collection 'Pets' already exists".to_string(),
                "environment 'Globals' already exists".to_string(),
            ]
        );
    }

    #[test]
    fn build_preview_without_conflicts_is_clean() {
        let bundle = sample_bundle();
        let preview = build_preview("Clean", &bundle, &[], &[]);
        assert!(preview.conflicts.is_empty());
        assert_eq!(preview.source_label, "Clean");
        assert_eq!(preview.total_requests, 1);
        assert_eq!(preview.secret_count, 1);
    }

    #[test]
    fn import_bundle_debug_never_leaks_secret_values() {
        let bundle = sample_bundle();
        let debug = format!("{bundle:?}");
        assert!(!debug.contains("sk-1"), "bundle debug must not leak secrets");
        assert!(debug.contains("api:col:c1:api_key"));
    }

    #[test]
    fn secret_key_belongs_to_skipped_matches_canonical_scopes() {
        let cols: HashSet<String> = ["c1".to_string()].into_iter().collect();
        let folders: HashSet<String> = ["f1".to_string()].into_iter().collect();
        let reqs: HashSet<String> = ["r1".to_string()].into_iter().collect();
        let envs: HashSet<String> = ["e1".to_string()].into_iter().collect();

        assert!(secret_key_belongs_to_skipped("api:col:c1:token", &cols, &folders, &reqs, &envs));
        assert!(secret_key_belongs_to_skipped("api:env:e1:key", &cols, &folders, &reqs, &envs));
        assert!(secret_key_belongs_to_skipped("api:auth:collection:c1:token", &cols, &folders, &reqs, &envs));
        assert!(secret_key_belongs_to_skipped("api:auth:folder:f1:password", &cols, &folders, &reqs, &envs));
        assert!(secret_key_belongs_to_skipped("api:auth:request:r1:value", &cols, &folders, &reqs, &envs));
        assert!(!secret_key_belongs_to_skipped("api:col:c2:token", &cols, &folders, &reqs, &envs));
        assert!(!secret_key_belongs_to_skipped("api:env:e2:key", &cols, &folders, &reqs, &envs));
        assert!(!secret_key_belongs_to_skipped("api:auth:request:r2:value", &cols, &folders, &reqs, &envs));
    }
}
