pub mod activity;
pub mod api_keys;
pub mod dbeaver;
pub mod drafts;
pub mod driver;
pub mod error;
pub mod export;
pub mod format_query;
pub mod history;
pub mod model;
pub mod params;
pub mod policy;
pub mod profile;
pub mod remote;
pub mod saved_queries;
pub mod secret;
pub mod settings;
pub mod staged_edit;
pub mod updater;
pub mod workspace;

pub use activity::{ActivityLogStore, McpActivityEntry};
pub use api_keys::{
    API_KEY_PREFIX, ApiKeyRecord, ApiKeyStore, CreateApiKeyRequest, CreatedApiKey,
    UpdateApiKeyRequest, api_key_preview_prefix, constant_time_eq, generate_api_key, hash_api_key,
};
pub use dbeaver::{
    DbeaverConnectionCandidate, DbeaverDiscoveryResult, DbeaverImportReport,
    default_dbeaver_workspace_paths, discover_dbeaver_workspace, import_dbeaver_candidates,
};
pub use drafts::{CreateDraftRequest, DraftStatus, DraftStore, QueryDraft};
pub use driver::{ConnectionManager, DatabaseDriver, DriverFactory, DriverRegistry};
pub use error::{QdxError, Result};
pub use export::{
    CsvDelimiter, CsvQuoteStyle, ExportFileSummary, ExportFormat, ExportOptions, LineEnding,
    NullRepresentation, export_result_preview, export_result_to_string, sanitize_export_filename,
    write_export_file,
};
pub use format_query::format_query;
pub use history::{HistoryStore, QueryHistoryRecord};
pub use model::{
    BrowseRequest, ColumnMeta, ConnectionHealth, ContainerKind, ContainerNode, DataValue,
    DocumentResult, DriverCapabilities, ExplainNode, ExplainPlan, FieldInfo, ForeignKeyInfo,
    IndexInfo, JoinSuggestion, MutationResult, NamespaceKind, NamespaceNode, ObjectSchema,
    ObjectStats, QueryResult, QueryResultKind, SchemaTree, TabularResult,
};
pub use params::{extract_named_params, substitute_named_params, substitute_named_params_bounded};
pub use policy::{
    BuiltSqlBrowseQuery, DEFAULT_MAX_ROWS, DEFAULT_TIMEOUT_MS, ExecutionPolicy,
    MAX_MONGO_INPUT_BYTES, MAX_REDIS_INPUT_BYTES, MAX_SQL_INPUT_BYTES, MCP_DEFAULT_MAX_ROWS,
    MCP_HARD_MAX_ROWS, MCP_SAMPLE_HARD_MAX_ROWS, MongoCommand, QueryClassification, QueryHazard,
    QueryRiskLevel, SqlDialect, build_sql_browse_query, build_sql_browse_query_for_driver,
    check_sql_input_limits, check_sql_input_limits_for_driver, classify_query,
    ensure_sql_confined_to_database, normalize_sql_where_clause, parse_and_validate_mongo_command,
    parse_and_validate_redis_commands, parse_mongo_browse_filter, redis_command_risk,
    redis_glob_escape, redis_quote_arg, validate_mongo_filter_readonly, validate_sql_statements,
    validate_sql_statements_for_driver, validate_sql_where_clause,
    validate_sql_where_clause_for_driver,
};
pub use profile::{
    AddProfileRequest, ConnectionProfile, DriverCatalogEntry, DriverKind, EnvironmentTag,
    ParsedUriMetadata, ProfileStore, ProfileTransferReport, RemoteOrigin, SanitizedProfile,
    TlsMode, build_uri_from_fields, default_config_dir, driver_catalog, parse_connection_uri,
    split_federated_name, transfer_profile, update_uri_preserving_password, validate_profile_name,
    with_uri_database,
};
pub use remote::{
    AddRemoteHostRequest, RemoteConnectionInfo, RemoteConnector, RemoteHostConfig, RemoteHostStore,
    RemoteSyncResult, RemoteYamlEntry, RemoteYamlManifest, normalize_remote_url,
};
pub use saved_queries::{SaveQueryRequest, SavedQuery, SavedQueryStore};
pub use secret::{
    KEYCHAIN_SERVICE, MemorySecretStore, OsKeychainStore, RedactedUri, RestrictedKeySecretStore,
    ScopedSecretStore, SecretStore, SecretString, VAULT_MASTER_KEY_ACCOUNT, VaultSecretStore,
    redact_secrets, sanitize_uri, write_private_file,
};
pub use settings::{
    AppSettings, AppearanceSettings, DEFAULT_MCP_PORT, DEFAULT_REMOTE_API_PORT, EditorSettings,
    GeneralSettings, McpSettings, RemoteApiSettings, SecuritySettings, SettingsStore,
    TableSettings, UpdateSettings,
};
pub use staged_edit::{StagedEdit, StagedEditBatch};
pub use updater::{
    ALLOWED_RELEASE_HOSTS, BuildInfo, DEFAULT_RELEASE_PUBKEY_HEX, DEFAULT_UPDATE_CHECK_TTL_SECS,
    InstallManagement, MANIFEST_SCHEMA_VERSION, MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES,
    MAX_SIGNATURE_BYTES, ReleaseArtifact, ReleaseManifest, SemVer, UpdateCacheStore,
    UpdateCheckCache, UpdateCheckResult, UpdateOffer, cleanup_stale_windows_backup,
    detect_install_management, is_auto_update_check_disabled_by_env, parse_and_verify_manifest,
    parse_ed25519_pubkey_hex, parse_ed25519_signature, replace_executable_atomically,
    smoke_test_staged_binary, validate_release_tag, validate_release_url,
    verify_manifest_signature, verify_sha256_hex,
};
pub use workspace::{
    CreateWorkspaceRequest, DEFAULT_WORKSPACE_ID, MAX_WORKSPACES, MAX_WORKSPACE_NAME_BYTES,
    TransferConflict, TransferMode, WorkspaceConfig, WorkspaceKind, WorkspacePaths,
    WorkspaceRegistry, validate_workspace_id, validate_workspace_name,
};
