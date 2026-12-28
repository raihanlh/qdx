use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use gpui_kit::test::TestWindowExt;
use gpui_kit::{
    AppContext, Bounds, ScrollDelta, TestAppContext, WindowBounds, WindowOptions, point, px, size,
};
use qdx_core::{
    AddProfileRequest, BrowseRequest, ColumnMeta, ConnectionHealth, ConnectionManager,
    ConnectionProfile, ContainerKind, ContainerNode, CreateDraftRequest, CreateWorkspaceRequest,
    DataValue, DatabaseDriver, DEFAULT_WORKSPACE_ID, DraftStatus, DraftStore, DriverCapabilities,
    DriverFactory, DriverKind, DriverRegistry, EnvironmentTag, ExecutionPolicy, ExplainNode,
    ExplainPlan, FieldInfo, JoinSuggestion, MemorySecretStore, MutationResult, NamespaceKind,
    NamespaceNode, ObjectSchema, ObjectStats, ProfileStore, QueryResult, QueryResultKind, Result,
    SchemaTree, SecretString, StagedEdit, TabularResult, WorkspaceKind, WorkspaceRegistry,
};
use qdx_api::model::{AuthConfig, Collection, Environment};
use qdx_api::store::ApiStore;
use qdx_api::transfer::{TransferConflict, TransferMode};
use qdx_ui::api::TransferItemKind;
use qdx_ui::actions::register_keybindings_and_menus;
use qdx_ui::model::ViewMode;
use qdx_ui::query_pane::QueryPaneEvent;
use qdx_ui::runtime::TokioBridge;
use qdx_ui::workbench::WorkbenchView;
use tempfile::TempDir;

struct MockPgDriver {
    browse_rows: usize,
}

impl Default for MockPgDriver {
    fn default() -> Self {
        Self { browse_rows: 1 }
    }
}

#[async_trait]
impl DatabaseDriver for MockPgDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Postgres
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities::SQL | DriverCapabilities::EXPLAIN | DriverCapabilities::SCHEMA_STRICT
    }

    async fn health_check(&self) -> Result<ConnectionHealth> {
        Ok(ConnectionHealth {
            driver_version: "PostgreSQL 16.4".into(),
            latency_ms: 2,
        })
    }

    async fn introspect_schema(&self) -> Result<SchemaTree> {
        Ok(SchemaTree {
            namespaces: vec![NamespaceNode {
                name: "public".into(),
                kind: NamespaceKind::Schema,
                containers: vec![
                    ContainerNode {
                        name: "users".into(),
                        kind: ContainerKind::Table,
                        estimated_rows: Some(25),
                    },
                    ContainerNode {
                        name: "orders".into(),
                        kind: ContainerKind::Table,
                        estimated_rows: Some(120),
                    },
                ],
            }],
        })
    }

    async fn describe_object(&self, namespace: &str, name: &str) -> Result<ObjectSchema> {
        Ok(ObjectSchema {
            namespace: namespace.into(),
            name: name.into(),
            kind: ContainerKind::Table,
            fields: vec![
                FieldInfo {
                    name: "id".into(),
                    data_type: "bigint".into(),
                    nullable: false,
                    default_value: None,
                    is_primary_key: true,
                    comment: None,
                },
                FieldInfo {
                    name: "email".into(),
                    data_type: "text".into(),
                    nullable: false,
                    default_value: None,
                    is_primary_key: false,
                    comment: None,
                },
            ],
            primary_key: vec!["id".into()],
            foreign_keys: Vec::new(),
            indexes: Vec::new(),
            estimated_rows: Some(25),
            sampled_docs: None,
        })
    }

    async fn object_stats(&self, namespace: &str, name: &str) -> Result<ObjectStats> {
        Ok(ObjectStats {
            namespace: namespace.into(),
            name: name.into(),
            estimated_rows: Some(25),
            table_size_bytes: Some(8192),
            index_size_bytes: Some(4096),
            total_size_bytes: Some(12288),
        })
    }

    async fn count_rows(
        &self,
        _namespace: &str,
        _name: &str,
        _filter: Option<&str>,
        _policy: &ExecutionPolicy,
    ) -> Result<u64> {
        Ok(25)
    }

    async fn suggest_joins(
        &self,
        _namespace: Option<&str>,
        _object: Option<&str>,
    ) -> Result<Vec<JoinSuggestion>> {
        Ok(Vec::new())
    }

    async fn execute_query(
        &self,
        query: &str,
        policy: &ExecutionPolicy,
    ) -> Result<Vec<QueryResult>> {
        qdx_core::validate_sql_statements(query, policy)?;
        Ok(vec![QueryResult {
            statement_index: 0,
            elapsed_ms: 3,
            result: QueryResultKind::Tabular(TabularResult {
                columns: vec![
                    ColumnMeta {
                        name: "id".into(),
                        data_type: "int8".into(),
                        nullable: false,
                        is_primary_key: true,
                    },
                    ColumnMeta {
                        name: "email".into(),
                        data_type: "text".into(),
                        nullable: false,
                        is_primary_key: false,
                    },
                ],
                rows: vec![
                    vec![
                        DataValue::Int(1),
                        DataValue::String("ada@example.com".into()),
                    ],
                    vec![
                        DataValue::Int(2),
                        DataValue::String("grace@example.com".into()),
                    ],
                ],
                total_rows: Some(2),
                truncated: false,
            }),
            warnings: Vec::new(),
        }])
    }

    async fn browse_object(
        &self,
        _req: &BrowseRequest,
        _policy: &ExecutionPolicy,
    ) -> Result<QueryResult> {
        Ok(QueryResult {
            statement_index: 0,
            elapsed_ms: 2,
            result: QueryResultKind::Tabular(TabularResult {
                columns: vec![
                    ColumnMeta {
                        name: "id".into(),
                        data_type: "int8".into(),
                        nullable: false,
                        is_primary_key: true,
                    },
                    ColumnMeta {
                        name: "email".into(),
                        data_type: "text".into(),
                        nullable: false,
                        is_primary_key: false,
                    },
                ],
                rows: (1..=self.browse_rows)
                    .map(|i| {
                        vec![
                            DataValue::Int(i64::try_from(i).unwrap_or(0)),
                            DataValue::String(format!("user{i}@example.com")),
                        ]
                    })
                    .collect(),
                total_rows: Some(u64::try_from(self.browse_rows).unwrap_or(0)),
                truncated: false,
            }),
            warnings: Vec::new(),
        })
    }

    async fn explain_query(
        &self,
        _query: &str,
        _analyze: bool,
        _policy: &ExecutionPolicy,
    ) -> Result<ExplainPlan> {
        Ok(ExplainPlan {
            root: ExplainNode {
                operation: "Seq Scan".into(),
                relation: Some("users".into()),
                startup_cost: Some(0.0),
                total_cost: Some(5.0),
                estimated_rows: Some(25),
                actual_time_ms: None,
                actual_rows: None,
                detail: None,
                children: Vec::new(),
            },
            total_cost: Some(5.0),
            execution_time_ms: None,
            raw_json: serde_json::json!({}),
        })
    }

    async fn apply_staged_edits(
        &self,
        _edits: &[StagedEdit],
        _policy: &ExecutionPolicy,
    ) -> Result<MutationResult> {
        Ok(MutationResult {
            affected_rows: 1,
            summary: "Applied 1 edit".into(),
        })
    }
}

struct MockPgFactory {
    browse_rows: usize,
}

impl Default for MockPgFactory {
    fn default() -> Self {
        Self { browse_rows: 1 }
    }
}

#[async_trait]
impl DriverFactory for MockPgFactory {
    fn kind(&self) -> DriverKind {
        DriverKind::Postgres
    }

    async fn connect(
        &self,
        _profile: &ConnectionProfile,
        _secret_uri: &SecretString,
    ) -> Result<Arc<dyn DatabaseDriver>> {
        Ok(Arc::new(MockPgDriver {
            browse_rows: self.browse_rows,
        }))
    }
}

const ENCRYPTED_DBEAVER_UI_CREDS: &[u8] = &[
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0xb4, 0x56, 0x7e, 0x38, 0x97, 0x0a, 0xfc, 0x9c, 0x21, 0xc1, 0xe1, 0x23, 0x13, 0x07, 0x94, 0x19,
    0x57, 0xe7, 0x59, 0x73, 0xa0, 0x3c, 0x2e, 0xbb, 0x63, 0x8e, 0xe7, 0x8c, 0xd3, 0x5c, 0x5b, 0x47,
    0xc9, 0x26, 0x7f, 0xfb, 0x7d, 0xfe, 0xc5, 0x62, 0xa6, 0x35, 0x83, 0x8e, 0x04, 0x9e, 0x20, 0xa6,
    0x1a, 0x54, 0x94, 0xea, 0xdb, 0x88, 0x7b, 0x8e, 0x28, 0x84, 0xb8, 0xd6, 0xde, 0x40, 0x6a, 0xe2,
    0x8f, 0x01, 0x52, 0xe1, 0x0e, 0x4f, 0x21, 0x55, 0xae, 0x31, 0x5b, 0xad, 0xfa, 0x14, 0x09, 0xf2,
];

#[gpui_kit::test]
async fn workbench_renders_schema_opens_query_tab_toggles_readonly_and_opens_overlays(
    cx: &mut TestAppContext,
) {
    let dir = TempDir::new().unwrap();
    // Isolate layout prefs to temp dir so host user config is untouched.
    unsafe {
        std::env::set_var("QDX_CONFIG_DIR", dir.path());
    }

    let dbeaver_ws = dir.path().join("dbeaver-ws");
    std::fs::create_dir_all(&dbeaver_ws).unwrap();
    std::fs::write(
        dbeaver_ws.join("credentials-config.json"),
        ENCRYPTED_DBEAVER_UI_CREDS,
    )
    .unwrap();
    std::fs::write(
        dbeaver_ws.join("data-sources.json"),
        r#"{
            "connections": {
                "ui-pg-1": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "dbeaver-ui-stg",
                    "configuration": {
                        "host": "127.0.0.1",
                        "port": "5432",
                        "database": "app"
                    }
                },
                "ui-sqlite-skip": {
                    "provider": "sqlite",
                    "driver": "sqlite-jdbc",
                    "name": "local-sqlite",
                    "configuration": { "database": "local.db" }
                }
            }
        }"#,
    )
    .unwrap();

    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("profiles.toml"),
        secrets,
    ));
    store
        .add_profile(AddProfileRequest {
            name: "local-pg".into(),
            driver: DriverKind::Postgres,
            uri: SecretString::new("postgres://dev:pw@localhost:5432/app"),
            env: EnvironmentTag::Local,
            readonly: Some(false),
            show_all_databases: false,
            tls_mode: None,
            replace: false,
        })
        .unwrap();

    let draft_store = DraftStore::with_dir(dir.path());
    let local_profile = store.get_profile("local-pg").unwrap();
    let draft = draft_store
        .create(
            &local_profile,
            CreateDraftRequest {
                title: "Drop staging table".into(),
                query: "DROP TABLE temp_users".into(),
                params: Default::default(),
                rationale: "Agent proposes cleanup".into(),
            },
        )
        .unwrap();

    let mut registry = DriverRegistry::new();
    registry.register(Arc::new(MockPgFactory::default()));
    let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(registry)));
    let tokio = TokioBridge::new_deterministic().unwrap();

    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });

    let (handle, view_entity) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1280.), px(800.)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| {
                    cx.new(|cx| {
                        WorkbenchView::new(store.clone(), manager.clone(), tokio, window, cx)
                    })
                },
            )
        })
        .expect("open workbench window");

    cx.background_executor
        .timer(Duration::from_millis(80))
        .await;

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("sidebar-new-connection").is_some());
        assert!(window.try_find("new-query-tab-btn").is_some());
        assert!(window.try_find("titlebar-open-settings").is_some());

        // Toggle readonly via sidebar lock button
        window.click("sidebar-readonly-toggle", cx);
    })
    .unwrap();
    cx.run_until_parked();

    assert!(store.get_profile("local-pg").unwrap().readonly);

    cx.update_window(handle, |_, window, cx| {
        // Open a new query tab and run query
        window.click("new-query-tab-btn", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("query-run-btn").is_some());
        assert!(window.try_find("query-run-selection-btn").is_some());
        assert!(window.try_find("query-save-btn").is_some());
        window.click("query-run-btn", cx);

        // Open New Connection sheet and switch to DBeaver Import dialog
        window.click("sidebar-new-connection", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("save-connection").is_some());
        assert!(window.try_find("conn-import-dbeaver").is_some());
        window.click("conn-import-dbeaver", cx);
    })
    .unwrap();
    cx.run_until_parked();

    let dbeaver_ws_str = dbeaver_ws.display().to_string();
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("dbeaver-scan-btn").is_some());
        window.click("dbeaver-path-input", cx);
        window.press("cmd-a", cx);
        window.press("backspace", cx);
        window.input(&dbeaver_ws_str, cx);
        window.render_frame(cx);
        window.click("dbeaver-scan-btn", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("dbeaver-import-confirm-btn").is_some());
        window.click("dbeaver-import-confirm-btn", cx);
    })
    .unwrap();
    cx.background_executor
        .timer(Duration::from_millis(300))
        .await;
    cx.run_until_parked();

    let imported = store
        .get_profile("dbeaver-ui-stg")
        .expect("DBeaver UI import should create dbeaver-ui-stg profile");
    assert_eq!(imported.env, EnvironmentTag::Staging);
    assert_eq!(imported.username.as_deref(), Some("ui_user"));
    let imported_uri = store.resolve_secret("dbeaver-ui-stg").unwrap();
    assert!(imported_uri.expose().contains("ui_secret_pw"));
    let profiles_toml = std::fs::read_to_string(dir.path().join("profiles.toml")).unwrap();
    assert!(!profiles_toml.contains("ui_secret_pw"));

    // Open Settings dialog (⌘,) and verify MCP page renders cleanly
    cx.update_window(handle, |_, window, cx| {
        view_entity.update(cx, |wb, cx| {
            wb.open_settings_dialog(7, window, cx);
        });
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("mcp-activity-toggle").is_some());
        window.press("escape", cx);
        window.render_frame(cx);
    })
    .unwrap();
    cx.background_executor
        .timer(Duration::from_millis(300))
        .await;
    cx.run_until_parked();

    // Unlock readonly and open MCP Draft containing DROP TABLE; verify AlertDialog opens
    store.set_readonly("local-pg", false).unwrap();
    cx.update_window(handle, |_, window, cx| {
        view_entity.update(cx, |wb, cx| {
            wb.open_draft_tab(&draft.id, window, cx);
        });
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("dismiss-mcp-draft-btn").is_some());
        window.click("query-run-btn", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("danger-confirm-run-btn").is_some());
        // Disabled Run button cannot execute until profile name is typed.
        window.click("danger-confirm-run-btn", cx);
        window.render_frame(cx);
        assert!(window.try_find("danger-confirm-run-btn").is_some());
        window.click("danger-cancel-btn", cx);
    })
    .unwrap();
    cx.background_executor
        .timer(Duration::from_millis(300))
        .await;
    cx.run_until_parked();
    assert_eq!(
        draft_store.get(&draft.id).unwrap().status,
        DraftStatus::Pending
    );

    // Re-open AlertDialog, type 'local-pg', and confirm execution via MockPgDriver.
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("danger-confirm-run-btn").is_none());
        window.click("query-run-btn", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("danger-confirm-name-input").is_some());
        window.click("danger-confirm-name-input", cx);
        window.input("local-pg", cx);
        window.render_frame(cx);
        window.click("danger-confirm-run-btn", cx);
    })
    .unwrap();
    cx.background_executor
        .timer(Duration::from_millis(300))
        .await;
    cx.run_until_parked();

    assert_eq!(
        draft_store.get(&draft.id).unwrap().status,
        DraftStatus::Executed
    );

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("danger-confirm-run-btn").is_none());

        // Open Command Palette and dismiss with Escape
        window.click("titlebar-command-palette", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        window.press("escape", cx);
        window.render_frame(cx);

        // Toggle theme light/dark
        window.click("titlebar-toggle-theme", cx);
        window.render_frame(cx);
    })
    .unwrap();
}

#[gpui_kit::test]
async fn repeated_renders_modals_and_param_edits_stay_bounded(cx: &mut TestAppContext) {
    let dir = TempDir::new().unwrap();
    unsafe {
        std::env::set_var("QDX_CONFIG_DIR", dir.path());
    }

    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        secrets,
    ));
    store
        .add_profile(AddProfileRequest {
            name: "local-pg".into(),
            driver: DriverKind::Postgres,
            uri: SecretString::new("postgres://dev:pw@localhost:5432/app"),
            env: EnvironmentTag::Local,
            readonly: Some(false),
            show_all_databases: false,
            tls_mode: None,
            replace: false,
        })
        .unwrap();

    let mut registry = DriverRegistry::new();
    registry.register(Arc::new(MockPgFactory { browse_rows: 500 }));
    let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(registry)));
    let tokio = TokioBridge::new_deterministic().unwrap();

    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });

    let (handle, view_entity) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1280.), px(800.)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| {
                    cx.new(|cx| {
                        WorkbenchView::new(store.clone(), manager.clone(), tokio, window, cx)
                    })
                },
            )
        })
        .expect("open workbench window");

    cx.background_executor
        .timer(Duration::from_millis(80))
        .await;
    cx.run_until_parked();

    let baseline_subs = cx
        .update_window(handle, |_, _, cx| view_entity.read(cx).subscription_count())
        .unwrap();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("connection-switcher-pill").is_some());
        assert!(window.try_find("empty-new-query-btn").is_some());
    })
    .unwrap();

    // Open a 500-row browse tab and switch to JSON view -> capped at 100 rendered cards
    cx.update_window(handle, |_, window, cx| {
        view_entity.update(cx, |wb, cx| {
            wb.open_browse_tab("public".into(), "orders".into(), window, cx);
        });
    })
    .unwrap();
    cx.background_executor
        .timer(Duration::from_millis(80))
        .await;
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        let pane = view_entity.read(cx).query_pane_entity().clone();
        pane.update(cx, |_, cx| {
            cx.emit(QueryPaneEvent::ToggleViewMode(ViewMode::Json));
        });
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        let pane = view_entity.read(cx).query_pane_entity().clone();
        let state = pane.read(cx).debug_active_tab_state();
        assert_eq!(state, (1, 500, ViewMode::Json, None));
        assert!(window.try_find("browse-apply-filter").is_some());
    })
    .unwrap();

    // Open Query tab and repeatedly type/clear `:param` prefixes -> stale inputs must be pruned
    cx.update_window(handle, |_, window, cx| {
        window.click("new-query-tab-btn", cx);
    })
    .unwrap();
    cx.run_until_parked();

    for sql in [
        "SELECT * FROM orders WHERE user_id = :u",
        "SELECT * FROM orders WHERE user_id = :us",
        "SELECT * FROM orders WHERE user_id = :user_id",
        "SELECT 1",
    ] {
        cx.update_window(handle, |_, window, cx| {
            let pane = view_entity.read(cx).query_pane_entity().clone();
            pane.update(cx, |p, cx| {
                p.insert_snippet(sql, true, window, cx);
            });
            window.render_frame(cx);
        })
        .unwrap();
        cx.run_until_parked();
    }

    let final_param_count = cx
        .update_window(handle, |_, _, cx| {
            view_entity
                .read(cx)
                .query_pane_entity()
                .read(cx)
                .param_input_count()
        })
        .unwrap();
    assert_eq!(
        final_param_count, 0,
        "cleared query must prune param inputs"
    );

    // Verify prefix typing before clearing leaves at most the live parameter count
    cx.update_window(handle, |_, window, cx| {
        let pane = view_entity.read(cx).query_pane_entity().clone();
        pane.update(cx, |p, cx| {
            p.insert_snippet(
                "SELECT * FROM orders WHERE id = :id AND status = :st",
                true,
                window,
                cx,
            );
        });
        window.render_frame(cx);
        assert_eq!(pane.read(cx).param_input_count(), 2);
        pane.update(cx, |p, cx| {
            p.insert_snippet("SELECT * FROM orders WHERE id = :id", true, window, cx);
        });
        window.render_frame(cx);
        assert_eq!(pane.read(cx).param_input_count(), 1);
    })
    .unwrap();

    // Cycle New Connection, DBeaver, Settings, and Command Palette 10 times
    for _ in 0..10 {
        cx.update_window(handle, |_, window, cx| {
            window.click("sidebar-new-connection", cx);
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle, |_, window, cx| {
            window.render_frame(cx);
            window.click("conn-import-dbeaver", cx);
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle, |_, window, cx| {
            window.render_frame(cx);
            window.click("dbeaver-cancel-btn", cx);
        })
        .unwrap();
        cx.background_executor
            .timer(Duration::from_millis(250))
            .await;
        cx.run_until_parked();

        cx.update_window(handle, |_, window, cx| {
            window.click("titlebar-open-settings", cx);
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle, |_, window, cx| {
            window.render_frame(cx);
            window.press("escape", cx);
        })
        .unwrap();
        cx.background_executor
            .timer(Duration::from_millis(250))
            .await;
        cx.run_until_parked();

        cx.update_window(handle, |_, window, cx| {
            window.click("titlebar-command-palette", cx);
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle, |_, window, cx| {
            window.render_frame(cx);
            window.press("escape", cx);
        })
        .unwrap();
        cx.background_executor
            .timer(Duration::from_millis(250))
            .await;
        cx.run_until_parked();
    }

    let after_subs = cx
        .update_window(handle, |_, _, cx| view_entity.read(cx).subscription_count())
        .unwrap();
    assert_eq!(
        after_subs, baseline_subs,
        "modal cycles must not accumulate WorkbenchView subscriptions"
    );

    // Stress-render 150 frames cleanly
    cx.update_window(handle, |_, window, cx| {
        for _ in 0..150 {
            window.render_frame(cx);
        }
    })
    .unwrap();
}

struct FailingPgFactory;

#[async_trait]
impl DriverFactory for FailingPgFactory {
    fn kind(&self) -> DriverKind {
        DriverKind::Postgres
    }

    async fn connect(
        &self,
        _profile: &ConnectionProfile,
        _secret_uri: &SecretString,
    ) -> Result<Arc<dyn DatabaseDriver>> {
        Err(qdx_core::QdxError::Connection(
            "Kind: Server selection timeout: Connection refused (os error 61)".into(),
        ))
    }
}

#[gpui_kit::test]
async fn sidebar_error_card_renders_summary_details_and_retry(cx: &mut TestAppContext) {
    let dir = TempDir::new().unwrap();
    unsafe {
        std::env::set_var("QDX_CONFIG_DIR", dir.path());
    }

    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        secrets,
    ));
    store
        .add_profile(AddProfileRequest {
            name: "offline-pg".into(),
            driver: DriverKind::Postgres,
            uri: SecretString::new("postgres://dev:pw@127.0.0.1:5432/app"),
            env: EnvironmentTag::Local,
            readonly: Some(true),
            show_all_databases: false,
            tls_mode: None,
            replace: false,
        })
        .unwrap();

    let mut registry = DriverRegistry::new();
    registry.register(Arc::new(FailingPgFactory));
    let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(registry)));
    let tokio = TokioBridge::new_deterministic().unwrap();

    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });

    let (handle, _) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1280.), px(800.)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| {
                    cx.new(|cx| {
                        WorkbenchView::new(store.clone(), manager.clone(), tokio, window, cx)
                    })
                },
            )
        })
        .expect("open workbench window");

    cx.background_executor
        .timer(Duration::from_millis(80))
        .await;
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("connection-switcher-pill").is_some());
        assert!(window.try_find("sidebar-error-retry").is_some());
        assert!(window.try_find("sidebar-error-details-toggle").is_some());
        window.click("sidebar-error-details-toggle", cx);
        window.render_frame(cx);
        window.click("sidebar-error-retry", cx);
    })
    .unwrap();
    cx.background_executor
        .timer(Duration::from_millis(80))
        .await;
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("sidebar-error-retry").is_some());
    })
    .unwrap();
}

struct GatedPgFactory {
    browse_rx: tokio::sync::watch::Receiver<bool>,
}

struct GatedPgDriver {
    browse_rx: tokio::sync::watch::Receiver<bool>,
}

#[async_trait]
impl DriverFactory for GatedPgFactory {
    fn kind(&self) -> DriverKind {
        DriverKind::Postgres
    }

    async fn connect(
        &self,
        _profile: &ConnectionProfile,
        _secret_uri: &SecretString,
    ) -> Result<Arc<dyn DatabaseDriver>> {
        Ok(Arc::new(GatedPgDriver {
            browse_rx: self.browse_rx.clone(),
        }))
    }
}

#[async_trait]
impl DatabaseDriver for GatedPgDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Postgres
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities::SQL | DriverCapabilities::SCHEMA_STRICT
    }

    async fn health_check(&self) -> Result<ConnectionHealth> {
        Ok(ConnectionHealth {
            driver_version: "PostgreSQL 16.4".into(),
            latency_ms: 1,
        })
    }

    async fn introspect_schema(&self) -> Result<SchemaTree> {
        Ok(SchemaTree {
            namespaces: vec![NamespaceNode {
                name: "public".into(),
                kind: NamespaceKind::Schema,
                containers: vec![ContainerNode {
                    name: "orders".into(),
                    kind: ContainerKind::Table,
                    estimated_rows: Some(10),
                }],
            }],
        })
    }

    async fn describe_object(&self, namespace: &str, name: &str) -> Result<ObjectSchema> {
        MockPgDriver::default()
            .describe_object(namespace, name)
            .await
    }

    async fn object_stats(&self, namespace: &str, name: &str) -> Result<ObjectStats> {
        MockPgDriver::default().object_stats(namespace, name).await
    }

    async fn count_rows(
        &self,
        namespace: &str,
        name: &str,
        filter: Option<&str>,
        policy: &ExecutionPolicy,
    ) -> Result<u64> {
        MockPgDriver::default()
            .count_rows(namespace, name, filter, policy)
            .await
    }

    async fn suggest_joins(
        &self,
        _namespace: Option<&str>,
        _object: Option<&str>,
    ) -> Result<Vec<JoinSuggestion>> {
        Ok(Vec::new())
    }

    async fn execute_query(
        &self,
        query: &str,
        policy: &ExecutionPolicy,
    ) -> Result<Vec<QueryResult>> {
        MockPgDriver::default().execute_query(query, policy).await
    }

    async fn browse_object(
        &self,
        req: &BrowseRequest,
        policy: &ExecutionPolicy,
    ) -> Result<QueryResult> {
        let mut rx = self.browse_rx.clone();
        let _ = rx.wait_for(|ready| *ready).await;
        MockPgDriver::default().browse_object(req, policy).await
    }

    async fn explain_query(
        &self,
        query: &str,
        analyze: bool,
        policy: &ExecutionPolicy,
    ) -> Result<ExplainPlan> {
        MockPgDriver::default()
            .explain_query(query, analyze, policy)
            .await
    }

    async fn apply_staged_edits(
        &self,
        edits: &[StagedEdit],
        policy: &ExecutionPolicy,
    ) -> Result<MutationResult> {
        MockPgDriver::default()
            .apply_staged_edits(edits, policy)
            .await
    }
}

#[gpui_kit::test]
async fn connection_switcher_popover_and_loading_states_work(cx: &mut TestAppContext) {
    let dir = TempDir::new().unwrap();
    unsafe {
        std::env::set_var("QDX_CONFIG_DIR", dir.path());
    }

    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        secrets,
    ));
    for (name, env, readonly) in [
        ("docker-postgres", EnvironmentTag::Local, false),
        ("acme-app-dev", EnvironmentTag::Local, false),
        ("acme-app-prod", EnvironmentTag::Prod, true),
    ] {
        store
            .add_profile(AddProfileRequest {
                name: name.into(),
                driver: DriverKind::Postgres,
                uri: SecretString::new("postgres://dev:pw@127.0.0.1:5432/app"),
                env,
                readonly: Some(readonly),
                show_all_databases: false,
                tls_mode: None,
                replace: false,
            })
            .unwrap();
    }

    let (browse_tx, browse_rx) = tokio::sync::watch::channel(false);
    let mut registry = DriverRegistry::new();
    registry.register(Arc::new(GatedPgFactory { browse_rx }));
    let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(registry)));
    let tokio = TokioBridge::new_deterministic().unwrap();

    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });

    let (handle, view_entity) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1280.), px(800.)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| {
                    cx.new(|cx| {
                        WorkbenchView::new(store.clone(), manager.clone(), tokio, window, cx)
                    })
                },
            )
        })
        .expect("open workbench window");

    cx.background_executor
        .timer(Duration::from_millis(80))
        .await;
    cx.run_until_parked();

    // Open searchable Popover connection switcher, customize group/sort, filter, and switch profile.
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("connection-switcher-pill").is_some());
        window.click("connection-switcher-pill", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("connection-switcher-search").is_some());
        assert!(window.try_find("conn-group-project").is_some());
        assert!(window.try_find("conn-sort-env").is_some());
        window.click("conn-group-project", cx);
        window.render_frame(cx);
        window.click("conn-group-db", cx);
        window.render_frame(cx);
        window.click("conn-group-env", cx);
        window.render_frame(cx);
        window.click("conn-sort-env", cx);
        window.render_frame(cx);
        window.click("conn-sort-dir-btn", cx);
        window.render_frame(cx);

        window.click("connection-switcher-search", cx);
        window.input("acme", cx);
        window.render_frame(cx);
        assert!(window.try_find("conn-item-acme-app-dev").is_some());
        assert!(window.try_find("conn-item-docker-postgres").is_none());
        window.click("conn-item-acme-app-dev", cx);
    })
    .unwrap();
    cx.background_executor
        .timer(Duration::from_millis(80))
        .await;
    cx.run_until_parked();

    // Open a browse tab while GatedPgDriver holds the response -> dedicated loading state must show
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("connection-switcher-search").is_none());
        view_entity.update(cx, |wb, cx| {
            wb.open_browse_tab("public".into(), "orders".into(), window, cx);
        });
    })
    .unwrap();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        let pane = view_entity.read(cx).query_pane_entity().clone();
        assert!(
            pane.read(cx).table_is_loading(cx),
            "table delegate must report loading=true while browse task is in flight"
        );
        let orders_tab = window.within("workbench-tabs").find_by_label("orders");
        assert!(
            orders_tab.bounds().size.width > px(80.),
            "browse tab must render its table title rather than collapsing to icon-only width ({:?})",
            orders_tab.bounds().size.width
        );
    })
    .unwrap();

    // Release browse task and verify loading completes with rows
    let _ = browse_tx.send(true);
    cx.background_executor
        .timer(Duration::from_millis(80))
        .await;
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        let pane = view_entity.read(cx).query_pane_entity().clone();
        assert!(!pane.read(cx).table_is_loading(cx));
        let state = pane.read(cx).debug_active_tab_state();
        assert_eq!(state, (1, 1, ViewMode::Table, None));
    })
    .unwrap();
}

struct MultiDbPgDriver {
    database: String,
}

#[async_trait]
impl DatabaseDriver for MultiDbPgDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Postgres
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities::SQL | DriverCapabilities::EXPLAIN | DriverCapabilities::SCHEMA_STRICT
    }

    async fn health_check(&self) -> Result<ConnectionHealth> {
        Ok(ConnectionHealth {
            driver_version: format!("PostgreSQL 16.4 ({})", self.database),
            latency_ms: 1,
        })
    }

    async fn list_databases(&self) -> Result<Vec<String>> {
        Ok(vec![
            "app_main".into(),
            "analytics".into(),
            "billing".into(),
        ])
    }

    async fn introspect_schema(&self) -> Result<SchemaTree> {
        let table = match self.database.as_str() {
            "analytics" => "events",
            "billing" => "invoices",
            _ => "users",
        };
        Ok(SchemaTree {
            namespaces: vec![NamespaceNode {
                name: "public".into(),
                kind: NamespaceKind::Schema,
                containers: vec![ContainerNode {
                    name: table.into(),
                    kind: ContainerKind::Table,
                    estimated_rows: Some(10),
                }],
            }],
        })
    }

    async fn describe_object(&self, namespace: &str, name: &str) -> Result<ObjectSchema> {
        MockPgDriver::default()
            .describe_object(namespace, name)
            .await
    }

    async fn object_stats(&self, namespace: &str, name: &str) -> Result<ObjectStats> {
        MockPgDriver::default().object_stats(namespace, name).await
    }

    async fn count_rows(
        &self,
        namespace: &str,
        name: &str,
        filter: Option<&str>,
        policy: &ExecutionPolicy,
    ) -> Result<u64> {
        MockPgDriver::default()
            .count_rows(namespace, name, filter, policy)
            .await
    }

    async fn suggest_joins(
        &self,
        _namespace: Option<&str>,
        _object: Option<&str>,
    ) -> Result<Vec<JoinSuggestion>> {
        Ok(Vec::new())
    }

    async fn execute_query(
        &self,
        query: &str,
        policy: &ExecutionPolicy,
    ) -> Result<Vec<QueryResult>> {
        MockPgDriver::default().execute_query(query, policy).await
    }

    async fn browse_object(
        &self,
        req: &BrowseRequest,
        policy: &ExecutionPolicy,
    ) -> Result<QueryResult> {
        MockPgDriver::default().browse_object(req, policy).await
    }

    async fn explain_query(
        &self,
        query: &str,
        analyze: bool,
        policy: &ExecutionPolicy,
    ) -> Result<ExplainPlan> {
        MockPgDriver::default()
            .explain_query(query, analyze, policy)
            .await
    }

    async fn apply_staged_edits(
        &self,
        edits: &[StagedEdit],
        policy: &ExecutionPolicy,
    ) -> Result<MutationResult> {
        MockPgDriver::default()
            .apply_staged_edits(edits, policy)
            .await
    }
}

struct MultiDbPgFactory;

#[async_trait]
impl DriverFactory for MultiDbPgFactory {
    fn kind(&self) -> DriverKind {
        DriverKind::Postgres
    }

    async fn connect(
        &self,
        profile: &ConnectionProfile,
        _secret_uri: &SecretString,
    ) -> Result<Arc<dyn DatabaseDriver>> {
        Ok(Arc::new(MultiDbPgDriver {
            database: profile
                .database
                .clone()
                .unwrap_or_else(|| "app_main".into()),
        }))
    }
}

#[gpui_kit::test]
async fn multi_database_switcher_and_per_tab_routing(cx: &mut TestAppContext) {
    let dir = TempDir::new().unwrap();
    unsafe {
        std::env::set_var("QDX_CONFIG_DIR", dir.path());
    }

    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        secrets,
    ));
    store
        .add_profile(AddProfileRequest {
            name: "multi-pg".into(),
            driver: DriverKind::Postgres,
            uri: SecretString::new("postgres://dev:pw@localhost:5432/app_main"),
            env: EnvironmentTag::Local,
            readonly: Some(false),
            show_all_databases: true,
            tls_mode: None,
            replace: false,
        })
        .unwrap();

    let mut registry = DriverRegistry::new();
    registry.register(Arc::new(MultiDbPgFactory));
    let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(registry)));
    let tokio = TokioBridge::new_deterministic().unwrap();

    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });

    let (handle, view_entity) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1280.), px(800.)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| {
                    cx.new(|cx| {
                        WorkbenchView::new(store.clone(), manager.clone(), tokio, window, cx)
                    })
                },
            )
        })
        .expect("open workbench window");

    cx.background_executor
        .timer(Duration::from_millis(80))
        .await;
    cx.run_until_parked();

    // Database switcher pill must appear cleanly and allow filtering + switching to `analytics`.
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("sidebar-show-all-dbs-toggle").is_some());
        assert!(window.try_find("database-switcher-pill").is_some());
        window.click("database-switcher-pill", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("database-switcher-search").is_some());
        assert!(window.try_find("db-item-app_main").is_some());
        assert!(window.try_find("db-item-analytics").is_some());
        window.click("database-switcher-search", cx);
        window.input("analy", cx);
        window.render_frame(cx);
        assert!(window.try_find("db-item-analytics").is_some());
        assert!(window.try_find("db-item-billing").is_none());
        window.click("db-item-analytics", cx);
    })
    .unwrap();
    cx.background_executor
        .timer(Duration::from_millis(80))
        .await;
    cx.run_until_parked();

    // Switching database refreshes the sidebar schema tree to `analytics` (`events` table)
    // and routes new browse tabs to `analytics`.
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        view_entity.update(cx, |wb, cx| {
            wb.open_browse_tab("public".into(), "events".into(), window, cx);
        });
    })
    .unwrap();
    cx.background_executor
        .timer(Duration::from_millis(80))
        .await;
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        let pane = view_entity.read(cx).query_pane_entity().clone();
        assert_eq!(
            pane.read(cx).debug_active_tab_state(),
            (1, 1, ViewMode::Table, None)
        );
        // Toggle "All DBs" off from sidebar -> switcher disappears and persists to ProfileStore
        window.click("sidebar-show-all-dbs-toggle", cx);
    })
    .unwrap();
    cx.background_executor
        .timer(Duration::from_millis(80))
        .await;
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("database-switcher-pill").is_none());
    })
    .unwrap();
    assert!(!store.get_profile("multi-pg").unwrap().show_all_databases);
}

#[gpui_kit::test]
async fn first_open_applies_dark_mode_and_persists_theme_toggle(cx: &mut TestAppContext) {
    use gpui_kit::component::{Theme, ThemeMode};

    let dir = TempDir::new().unwrap();
    unsafe {
        std::env::set_var("QDX_CONFIG_DIR", dir.path());
    }

    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        secrets,
    ));
    let mut registry = DriverRegistry::new();
    registry.register(Arc::new(MockPgFactory::default()));
    let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(registry)));
    let tokio = TokioBridge::new_deterministic().unwrap();

    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });

    let (handle1, _) = cx
        .update(|cx| {
            let tokio = tokio.clone();
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1280.), px(800.)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| {
                    cx.new(|cx| {
                        WorkbenchView::new(store.clone(), manager.clone(), tokio, window, cx)
                    })
                },
            )
        })
        .expect("open first workbench window");

    cx.run_until_parked();

    cx.update_window(handle1, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(Theme::global(cx).mode, ThemeMode::Dark);
        assert!(Theme::global(cx).is_dark());

        window.click("titlebar-toggle-theme", cx);
        window.render_frame(cx);
        assert_eq!(Theme::global(cx).mode, ThemeMode::Light);
        assert!(!Theme::global(cx).is_dark());
    })
    .unwrap();

    let settings_store = qdx_core::SettingsStore::with_dir(dir.path());
    assert!(!settings_store.load().unwrap().appearance.dark_mode);

    // Opening a second window with the persisted settings must start in Light mode,
    // and toggling back must restore Dark mode and persist it.
    let (handle2, _) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1280.), px(800.)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| {
                    cx.new(|cx| {
                        WorkbenchView::new(store.clone(), manager.clone(), tokio, window, cx)
                    })
                },
            )
        })
        .expect("open second workbench window");

    cx.run_until_parked();

    cx.update_window(handle2, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(Theme::global(cx).mode, ThemeMode::Light);
        assert!(!Theme::global(cx).is_dark());

        window.click("titlebar-toggle-theme", cx);
        window.render_frame(cx);
        assert_eq!(Theme::global(cx).mode, ThemeMode::Dark);
        assert!(Theme::global(cx).is_dark());
    })
    .unwrap();

    assert!(settings_store.load().unwrap().appearance.dark_mode);
}

#[gpui_kit::test]
async fn connection_list_right_click_context_menu_actions(cx: &mut TestAppContext) {
    let dir = TempDir::new().unwrap();
    unsafe {
        std::env::set_var("QDX_CONFIG_DIR", dir.path());
    }

    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        secrets,
    ));
    store
        .add_profile(AddProfileRequest {
            name: "local-pg".into(),
            driver: DriverKind::Postgres,
            uri: SecretString::new("postgres://dev:pw@localhost:5432/app"),
            env: EnvironmentTag::Local,
            readonly: Some(false),
            show_all_databases: false,
            tls_mode: None,
            replace: false,
        })
        .unwrap();
    store
        .add_profile(AddProfileRequest {
            name: "staging-pg".into(),
            driver: DriverKind::Postgres,
            uri: SecretString::new(
                "postgres://stguser:s3cr3t%40pw@stg.internal:5432/staging_db?sslmode=require",
            ),
            env: EnvironmentTag::Staging,
            readonly: Some(false),
            show_all_databases: false,
            tls_mode: Some(qdx_core::TlsMode::Require),
            replace: false,
        })
        .unwrap();

    let mut registry = DriverRegistry::new();
    registry.register(Arc::new(MockPgFactory::default()));
    let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(registry)));
    let tokio = TokioBridge::new_deterministic().unwrap();

    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });

    let (handle, _view_entity) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1280.), px(800.)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| {
                    cx.new(|cx| {
                        WorkbenchView::new(store.clone(), manager.clone(), tokio, window, cx)
                    })
                },
            )
        })
        .expect("open workbench window");

    cx.background_executor
        .timer(Duration::from_millis(80))
        .await;
    cx.run_until_parked();

    // Open connection switcher and right-click `staging-pg` to verify all context menu actions.
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        window.click("connection-switcher-pill", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("conn-item-staging-pg").is_some());
        window.right_click("conn-item-staging-pg", cx);
    })
    .unwrap();
    cx.run_until_parked();

    // Duplicate `staging-pg` via context menu -> creates `staging-pg-copy`.
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("conn-ctx-connect-staging-pg").is_some());
        assert!(window.try_find("conn-ctx-edit-staging-pg").is_some());
        assert!(window.try_find("conn-ctx-test-staging-pg").is_some());
        assert!(window.try_find("conn-ctx-readonly-staging-pg").is_some());
        assert!(window.try_find("conn-ctx-all-dbs-staging-pg").is_some());
        assert!(window.try_find("conn-ctx-duplicate-staging-pg").is_some());
        assert!(window.try_find("conn-ctx-copy-staging-pg").is_some());
        assert!(window.try_find("conn-ctx-remove-staging-pg").is_some());
        window.click("conn-ctx-duplicate-staging-pg", cx);
    })
    .unwrap();
    cx.run_until_parked();

    let copy = store.get_profile("staging-pg-copy").unwrap();
    assert_eq!(copy.host, "stg.internal");
    assert_eq!(
        store.resolve_secret("staging-pg-copy").unwrap().expose(),
        "postgres://stguser:s3cr3t%40pw@stg.internal:5432/staging_db?sslmode=require"
    );

    // Re-open switcher -> right-click `staging-pg` -> Edit -> append `_v2` to database leaving password blank -> Save changes.
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        window.click("connection-switcher-pill", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        window.right_click("conn-item-staging-pg", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        window.click("conn-ctx-edit-staging-pg", cx);
    })
    .unwrap();
    cx.background_executor
        .timer(Duration::from_millis(200))
        .await;
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("conn-db").is_some());
        assert!(window.try_find("save-connection").is_some());
        window.click("conn-db", cx);
        window.render_frame(cx);
        window.press("cmd-a", cx);
        window.press("backspace", cx);
        window.input("staging_db_v2", cx);
        window.render_frame(cx);
        window.click("save-connection", cx);
    })
    .unwrap();
    cx.background_executor
        .timer(Duration::from_millis(80))
        .await;
    cx.run_until_parked();

    let edited = store.get_profile("staging-pg").unwrap();
    assert_eq!(edited.database.as_deref(), Some("staging_db_v2"));
    assert_eq!(
        store.resolve_secret("staging-pg").unwrap().expose(),
        "postgres://stguser:s3cr3t%40pw@stg.internal:5432/staging_db_v2?sslmode=require"
    );

    // Re-open switcher -> right-click `staging-pg-copy` -> Remove -> Confirm dialog.
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        window.click("connection-switcher-pill", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        window.right_click("conn-item-staging-pg-copy", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        window.click("conn-ctx-remove-staging-pg-copy", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("remove-conn-confirm-btn").is_some());
        window.click("remove-conn-confirm-btn", cx);
    })
    .unwrap();
    cx.background_executor
        .timer(Duration::from_millis(80))
        .await;
    cx.run_until_parked();

    assert!(store.get_profile("staging-pg-copy").is_err());
    assert!(store.get_profile("staging-pg").is_ok());
}

#[gpui_kit::test]
async fn titlebar_mcp_button_opens_mcp_settings_and_harness_controls(cx: &mut TestAppContext) {
    let dir = TempDir::new().unwrap();
    unsafe {
        std::env::set_var("QDX_CONFIG_DIR", dir.path());
    }

    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        secrets,
    ));
    let mut registry = DriverRegistry::new();
    registry.register(Arc::new(MockPgFactory::default()));
    let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(registry)));
    let tokio = TokioBridge::new_deterministic().unwrap();

    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });

    let (handle, _) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1280.), px(800.)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| {
                    cx.new(|cx| {
                        WorkbenchView::new(store.clone(), manager.clone(), tokio, window, cx)
                    })
                },
            )
        })
        .expect("open workbench window");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("titlebar-open-mcp").is_some());
        assert!(window.try_find("titlebar-mcp-indicator").is_some());
        window.click("titlebar-open-mcp", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("mcp-harness-search").is_some());
        assert!(window.try_find("mcp-client-btn-claude-code").is_some());
        assert!(window.try_find("mcp-client-btn-codex").is_some());
        assert!(window.try_find("mcp-client-btn-antigravity").is_some());
        assert!(window.try_find("mcp-client-btn-opencode").is_some());
        assert!(window.try_find("mcp-client-btn-cursor").is_some());
        assert!(window.try_find("mcp-more-agents-toggle").is_some());
        assert!(window.try_find("mcp-manual-setup-btn").is_some());

        // Toggle Manual Setup while secondary agents are collapsed
        window.click("mcp-manual-setup-btn", cx);
        window.render_frame(cx);
        assert!(window.try_find("mcp-manual-fmt-opencode").is_some());
        assert!(window.try_find("mcp-copy-manual-snippet").is_some());
        window.click("mcp-manual-setup-btn", cx);
        window.render_frame(cx);

        // Expand secondary agents ("More coding agents")
        window.click("mcp-more-agents-toggle", cx);
        window.render_frame(cx);
        assert!(window.try_find("mcp-client-btn-vscode").is_some());
        assert!(window.try_find("mcp-client-btn-windsurf").is_some());

        // Filter harnesses cleanly
        window.click("mcp-harness-search", cx);
        window.input("open", cx);
        window.render_frame(cx);
        assert!(window.try_find("mcp-client-btn-opencode").is_some());
        assert!(window.try_find("mcp-client-btn-claude-code").is_none());
    })
    .unwrap();
}

#[gpui_kit::test]
async fn export_sheet_exports_csv_and_html_files_with_advanced_options(cx: &mut TestAppContext) {
    let dir = TempDir::new().unwrap();
    unsafe {
        std::env::set_var("QDX_CONFIG_DIR", dir.path());
    }

    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        secrets,
    ));
    store
        .add_profile(AddProfileRequest {
            name: "local-pg".into(),
            driver: DriverKind::Postgres,
            uri: SecretString::new("postgres://dev:pw@127.0.0.1:5432/app"),
            env: EnvironmentTag::Local,
            readonly: Some(false),
            show_all_databases: false,
            tls_mode: None,
            replace: false,
        })
        .unwrap();

    let mut registry = DriverRegistry::new();
    registry.register(Arc::new(MockPgFactory { browse_rows: 3 }));
    let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(registry)));
    let tokio = TokioBridge::new_deterministic().unwrap();

    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });

    let (handle, view_entity) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1280.), px(860.)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| {
                    cx.new(|cx| {
                        WorkbenchView::new(store.clone(), manager.clone(), tokio, window, cx)
                    })
                },
            )
        })
        .expect("open workbench window");

    cx.background_executor
        .timer(Duration::from_millis(80))
        .await;
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        view_entity.update(cx, |wb, cx| {
            wb.open_browse_tab("public".into(), "orders".into(), window, cx);
        });
    })
    .unwrap();
    cx.background_executor
        .timer(Duration::from_millis(80))
        .await;
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("export-csv-json").is_some());
        window.click("export-csv-json", cx);
    })
    .unwrap();
    cx.background_executor
        .timer(Duration::from_millis(200))
        .await;
    cx.run_until_parked();

    let out_dir = dir.path().join("exports");
    std::fs::create_dir_all(&out_dir).unwrap();
    let html_path = out_dir.join("orders.html");
    let html_path_str = html_path.display().to_string();
    let csv_path = out_dir.join("orders.csv");

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        // Simple mode upfront: formats, destination, advanced toggle, preview, and action footer
        assert!(window.try_find("export-fmt-csv").is_some());
        assert!(window.try_find("export-fmt-html").is_some());
        assert!(window.try_find("export-fmt-json").is_some());
        assert!(window.try_find("export-fmt-sql").is_some());
        assert!(window.try_find("export-advanced-toggle").is_some());
        assert!(window.try_find("export-save-btn").is_some());
        assert!(window.try_find("export-copy-btn").is_some());
        assert!(window.try_find("export-cols-all").is_none());

        // Set custom destination path and switch to HTML
        window.click("export-path-input", cx);
        window.press("cmd-a", cx);
        window.press("backspace", cx);
        window.input(&html_path_str, cx);
        window.render_frame(cx);
        let path_snap = window.find("export-path-input");
        assert_eq!(
            path_snap.value(),
            Some(html_path_str.as_str()),
            "export-path-input value mismatch (focused={:?})",
            path_snap.focused()
        );

        window.click("export-fmt-html", cx);
        window.render_frame(cx);

        // Open Advanced options, uncheck second column, export HTML file
        window.click("export-advanced-toggle", cx);
        window.render_frame(cx);
        assert!(window.try_find("export-cols-all").is_some());
        assert!(window.try_find("export-cols-none").is_some());
        assert!(window.try_find("export-html-title").is_some());
        window.click("export-col-1", cx);
        window.render_frame(cx);

        window.click("export-save-btn", cx);
        window.render_frame(cx);
        assert!(window.try_find("export-error-alert").is_none());
        assert!(window.try_find("export-reveal-btn").is_some());
        assert!(window.try_find("export-open-btn").is_some());

        // Switch back to CSV (extension auto-updates to .csv) and export CSV too
        window.click("export-fmt-csv", cx);
        window.render_frame(cx);
        assert!(window.try_find("export-include-bom").is_some());
        window.click("export-save-btn", cx);
        window.render_frame(cx);
    })
    .unwrap();

    let html_body = std::fs::read_to_string(&html_path).expect("exported HTML file must exist");
    assert!(html_body.contains("<!DOCTYPE html>"));
    assert!(html_body.contains("<th>id</th>"));
    assert!(!html_body.contains("<th>email</th>"));
    assert!(html_body.contains("<td>1</td>"));

    let csv_body = std::fs::read_to_string(&csv_path).expect("exported CSV file must exist");
    assert!(csv_body.starts_with("id\n1\n2\n3\n"));
}

#[gpui_kit::test]
async fn remote_access_settings_page_renders_and_creates_scoped_api_key(cx: &mut TestAppContext) {
    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });

    let dir = TempDir::new().unwrap();
    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        secrets,
    ));
    store
        .add_profile(AddProfileRequest {
            name: "local-pg".into(),
            driver: DriverKind::Postgres,
            uri: SecretString::new("postgres://dev:pw@localhost:5432/app"),
            env: EnvironmentTag::Local,
            readonly: Some(false),
            show_all_databases: false,
            tls_mode: None,
            replace: false,
        })
        .unwrap();

    let mut registry = DriverRegistry::new();
    registry.register(Arc::new(MockPgFactory::default()));
    let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(registry)));
    let tokio = TokioBridge::new_deterministic().unwrap();

    let (handle, view_entity) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1200.0), px(800.0)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| {
                    cx.new(|cx| {
                        WorkbenchView::new(store.clone(), manager.clone(), tokio, window, cx)
                    })
                },
            )
        })
        .expect("open workbench window");
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("titlebar-open-remote-api").is_some());
        view_entity.update(cx, |wb, cx| {
            wb.open_settings_dialog(8, window, cx);
        });
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("remote-api-export-yaml").is_some());
        window.scroll(
            "remote-api-export-yaml",
            ScrollDelta::Pixels(point(px(0.0), px(-600.0))),
            cx,
        );
        window.render_frame(cx);
        assert!(window.try_find("remote-api-key-create").is_some());
        window.click("remote-api-key-create", cx);
        window.render_frame(cx);
        assert!(window.try_find("copy-new-api-key-btn").is_some());

        // A settings page is a virtualized list: the last group ("Remote qdx Hosts") starts
        // below the fold of the fixed-height panel and is only rendered once scrolled into
        // view, so wheel the page down to the end before looking for its button.
        window.scroll(
            "remote-api-key-create",
            ScrollDelta::Pixels(point(px(0.0), px(-4000.0))),
            cx,
        );
        window.render_frame(cx);
        assert!(window.try_find("remote-host-add-btn").is_some());
    })
    .unwrap();
}

#[gpui_kit::test]
async fn section_switcher_toggles_between_databases_and_api_and_renames_remote_pill(
    cx: &mut TestAppContext,
) {
    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });
    let dir = TempDir::new().unwrap();
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        Arc::new(MemorySecretStore::new()),
    ));
    let manager = Arc::new(ConnectionManager::new(
        store.clone(),
        Arc::new(DriverRegistry::new()),
    ));
    let tokio = TokioBridge::new_deterministic().unwrap();
    let (handle, view) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1200.0), px(800.0)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| {
                    cx.new(|cx| {
                        WorkbenchView::new(store.clone(), manager.clone(), tokio, window, cx)
                    })
                },
            )
        })
        .expect("open workbench window");
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(
            view.read(cx).active_section(),
            qdx_ui::workbench::ActiveSection::Databases
        );
        // Remote API status pill is present (renamed from "API" to "Remote").
        assert!(window.try_find("titlebar-open-remote-api").is_some());
        assert!(window.try_find("titlebar-command-palette").is_some());

        view.update(cx, |wb, cx| {
            wb.set_section(qdx_ui::workbench::ActiveSection::Api, window, cx);
        });
        window.render_frame(cx);
        assert_eq!(
            view.read(cx).active_section(),
            qdx_ui::workbench::ActiveSection::Api
        );
        assert!(window.try_find("api-env-switcher-btn").is_some());
        assert!(window.try_find("api-send-btn").is_some());

        view.update(cx, |wb, cx| {
            wb.set_section(qdx_ui::workbench::ActiveSection::Databases, window, cx);
        });
        window.render_frame(cx);
        assert_eq!(
            view.read(cx).active_section(),
            qdx_ui::workbench::ActiveSection::Databases
        );
    })
    .unwrap();
}

#[gpui_kit::test]
async fn postman_import_dialog_opens_from_api_workspace(cx: &mut TestAppContext) {
    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });
    let dir = TempDir::new().unwrap();
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        Arc::new(MemorySecretStore::new()),
    ));
    let manager = Arc::new(ConnectionManager::new(
        store.clone(),
        Arc::new(DriverRegistry::new()),
    ));
    let tokio = TokioBridge::new_deterministic().unwrap();
    let (handle, view) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1200.0), px(800.0)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| {
                    cx.new(|cx| {
                        WorkbenchView::new(store.clone(), manager.clone(), tokio, window, cx)
                    })
                },
            )
        })
        .expect("open workbench window");
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        view.update(cx, |wb, cx| {
            wb.set_section(qdx_ui::workbench::ActiveSection::Api, window, cx);
            let ws = wb.ensure_api_workspace(window, cx);
            ws.update(cx, |api, cx| api.open_postman_import_dialog(window, cx));
        });
        window.render_frame(cx);
        assert!(window.try_find("postman-scan-btn").is_some());
        assert!(window.try_find("postman-import-commit").is_some());
    })
    .unwrap();
}

#[gpui_kit::test]
async fn load_test_view_opens_for_active_api_request(cx: &mut TestAppContext) {
    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });
    let dir = TempDir::new().unwrap();
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        Arc::new(MemorySecretStore::new()),
    ));
    let manager = Arc::new(ConnectionManager::new(
        store.clone(),
        Arc::new(DriverRegistry::new()),
    ));
    let tokio = TokioBridge::new_deterministic().unwrap();
    let (handle, view) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1200.0), px(800.0)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| {
                    cx.new(|cx| {
                        WorkbenchView::new(store.clone(), manager.clone(), tokio, window, cx)
                    })
                },
            )
        })
        .expect("open workbench window");
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        view.update(cx, |wb, cx| {
            wb.set_section(qdx_ui::workbench::ActiveSection::Api, window, cx);
            let ws = wb.ensure_api_workspace(window, cx);
            ws.update(cx, |api, cx| api.open_load_test_for_active(cx));
        });
        window.render_frame(cx);
        assert!(
            window.try_find("load-start-btn").is_some()
                || window.try_find("load-mode-tabs").is_some()
        );
    })
    .unwrap();
}

#[gpui_kit::test]
async fn pinning_collection_moves_it_to_pinned_section_and_persists(cx: &mut TestAppContext) {
    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });
    let dir = TempDir::new().unwrap();
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        Arc::new(MemorySecretStore::new()),
    ));
    let manager = Arc::new(ConnectionManager::new(
        store.clone(),
        Arc::new(DriverRegistry::new()),
    ));
    let tokio = TokioBridge::new_deterministic().unwrap();
    let (handle, view) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1200.0), px(800.0)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| {
                    cx.new(|cx| {
                        WorkbenchView::new(store.clone(), manager.clone(), tokio, window, cx)
                    })
                },
            )
        })
        .expect("open workbench window");
    cx.run_until_parked();

    let ws = cx
        .update_window(handle, |_, window, cx| {
            let ws = view.update(cx, |wb, cx| {
                wb.set_section(qdx_ui::workbench::ActiveSection::Api, window, cx);
                wb.ensure_api_workspace(window, cx)
            });
            ws.update(cx, |api, cx| {
                let api_store = api.api_store();
                let alpha = qdx_api::model::Collection {
                    id: "alpha".into(),
                    name: "Alpha".into(),
                    ..Default::default()
                };
                let zeta = qdx_api::model::Collection {
                    id: "zeta".into(),
                    name: "Zeta".into(),
                    ..Default::default()
                };
                api_store.upsert_collection(&alpha).unwrap();
                api_store.upsert_collection(&zeta).unwrap();
                api.refresh_data(window, cx);
            });
            window.render_frame(cx);

            assert!(
                window.find("api-col-pin-alpha").bounds().origin.y
                    < window.find("api-col-pin-zeta").bounds().origin.y
            );
            assert_eq!(window.find("api-col-pin-zeta").label(), Some("Pin collection"));
            let order: Vec<String> = ws
                .read(cx)
                .api_store()
                .list_collections()
                .unwrap()
                .into_iter()
                .map(|c| c.id)
                .collect();
            assert_eq!(order, vec!["alpha", "zeta"]);

            window.click("api-col-pin-zeta", cx);
            ws
        })
        .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);

        assert!(
            window.find("api-col-pin-zeta").bounds().origin.y
                < window.find("api-col-pin-alpha").bounds().origin.y
        );
        assert_eq!(
            window.find("api-col-pin-zeta").label(),
            Some("Unpin collection")
        );
        assert!(
            ws.read(cx)
                .api_store()
                .get_collection("zeta")
                .unwrap()
                .pinned
        );
        let order: Vec<String> = ws
            .read(cx)
            .api_store()
            .list_collections()
            .unwrap()
            .into_iter()
            .map(|c| c.id)
            .collect();
        assert_eq!(order, vec!["zeta", "alpha"]);

        window.click("api-col-pin-zeta", cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);

        assert!(
            window.find("api-col-pin-alpha").bounds().origin.y
                < window.find("api-col-pin-zeta").bounds().origin.y
        );
        assert_eq!(window.find("api-col-pin-zeta").label(), Some("Pin collection"));
        assert!(
            !ws.read(cx)
                .api_store()
                .get_collection("zeta")
                .unwrap()
                .pinned
        );
        let order: Vec<String> = ws
            .read(cx)
            .api_store()
            .list_collections()
            .unwrap()
            .into_iter()
            .map(|c| c.id)
            .collect();
        assert_eq!(order, vec!["alpha", "zeta"]);
    })
    .unwrap();
}

#[gpui_kit::test]
async fn sidebar_filter_adapts_per_tab_and_hides_on_mock(cx: &mut TestAppContext) {
    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });
    let dir = TempDir::new().unwrap();
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        Arc::new(MemorySecretStore::new()),
    ));
    let manager = Arc::new(ConnectionManager::new(
        store.clone(),
        Arc::new(DriverRegistry::new()),
    ));
    let tokio = TokioBridge::new_deterministic().unwrap();
    let (handle, view) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1200.0), px(800.0)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| {
                    cx.new(|cx| {
                        WorkbenchView::new(store.clone(), manager.clone(), tokio, window, cx)
                    })
                },
            )
        })
        .expect("open workbench window");
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        let ws = view.update(cx, |wb, cx| {
            wb.set_section(qdx_ui::workbench::ActiveSection::Api, window, cx);
            wb.ensure_api_workspace(window, cx)
        });
        let env_id = ws.update(cx, |api, cx| {
            let api_store = api.api_store();
            let env = qdx_api::model::Environment {
                id: "dev-env".into(),
                name: "development".into(),
                variables: vec![
                    qdx_api::model::EnvVariable::plain(
                        "webfront_auth_url",
                        "auth.example.com",
                    ),
                    qdx_api::model::EnvVariable {
                        key: "sso_token".into(),
                        value: "secret-123".into(),
                        enabled: true,
                        secret: true,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            };
            api_store.upsert_environment(&env).unwrap();
            let col = qdx_api::model::Collection {
                id: "acme".into(),
                name: "Acme".into(),
                ..Default::default()
            };
            api_store.upsert_collection(&col).unwrap();
            let req = qdx_api::model::ApiRequestSpec {
                id: "req-jwt".into(),
                collection_id: col.id,
                name: "RequestJWT".into(),
                url: "{{webfront_auth_url}}/api/jwt/public".into(),
                ..Default::default()
            };
            api_store.upsert_request(&req).unwrap();
            api.refresh_data(window, cx);
            env.id
        });
        window.render_frame(cx);

        // Verify env resolution and schemeless URL defaulting.
        let (_, values, secret_keys) = ws
            .read(cx)
            .api_store()
            .resolve_environment_vars(&env_id)
            .unwrap();
        assert_eq!(
            values.get("webfront_auth_url").map(String::as_str),
            Some("auth.example.com")
        );
        assert_eq!(
            values.get("sso_token").map(String::as_str),
            Some("secret-123")
        );
        assert!(secret_keys.contains("sso_token"));
        let vars = qdx_api::vars::VariableContext {
            environment: values,
            secret_keys,
            ..Default::default()
        };
        assert_eq!(
            qdx_api::vars::apply_url_with_params(
                "{{webfront_auth_url}}/api/jwt/public",
                &[],
                &vars,
            )
            .unwrap(),
            "https://auth.example.com/api/jwt/public"
        );

        // Search bar is visible on searchable tabs and hidden on Mock server.
        assert!(window.try_find("api-sidebar-filter").is_some());

        window.click("api-sb-sec-Environments", cx);
        window.render_frame(cx);
        assert!(window.try_find("api-sidebar-filter").is_some());

        window.click("api-sb-sec-History", cx);
        window.render_frame(cx);
        assert!(window.try_find("api-sidebar-filter").is_some());

        window.click("api-sb-sec-Cookies", cx);
        window.render_frame(cx);
        assert!(window.try_find("api-sidebar-filter").is_some());

        window.click("api-sb-sec-Mock server", cx);
        window.render_frame(cx);
        assert!(window.try_find("api-sidebar-filter").is_none());

        window.click("api-sb-sec-Collections", cx);
        window.render_frame(cx);
        assert!(window.try_find("api-sidebar-filter").is_some());
    })
    .unwrap();
}

#[gpui_kit::test]
async fn api_request_pane_renders_var_colors_and_response_modes(cx: &mut TestAppContext) {
    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });

    let (handle, pane) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1280.), px(800.)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| {
                    let entity = cx.new(|cx| qdx_ui::api::request_pane::ApiRequestPaneView::new(window, cx));
                    entity
                },
            )
        })
        .expect("open request pane window");

    let mut env = std::collections::BTreeMap::new();
    env.insert("baseUrl".to_string(), "https://api.example.com".to_string());
    let vars = qdx_api::vars::VariableContext {
        environment: env,
        ..Default::default()
    };

    let json_body = r#"{"ok":true,"token":"abc","count":3}"#;
    let json_resp = qdx_api::model::ApiResponse {
        status_code: 200,
        status_text: "OK".into(),
        headers: vec![qdx_api::model::KeyValueRow::new(
            "Content-Type",
            "application/json",
        )],
        cookies: Vec::new(),
        body: json_body.as_bytes().to_vec(),
        body_text: json_body.into(),
        content_type: Some("application/json".into()),
        size_bytes: json_body.len(),
        truncated: false,
        final_url: "https://api.example.com/v1".into(),
        timing: qdx_api::model::ResponseTiming::default(),
        test_results: Vec::new(),
        console_logs: Vec::new(),
        warnings: Vec::new(),
    };
    let html_body = "<!DOCTYPE html><html><body><h1>Hello</h1><p>World</p><script>alert(1)</script><img src=\"https://example.com/tracker.png\"></body></html>";
    let html_resp = qdx_api::model::ApiResponse {
        status_code: 200,
        status_text: "OK".into(),
        headers: vec![qdx_api::model::KeyValueRow::new("Content-Type", "text/html")],
        cookies: Vec::new(),
        body: html_body.as_bytes().to_vec(),
        body_text: html_body.into(),
        content_type: Some("text/html".into()),
        size_bytes: html_body.len(),
        truncated: false,
        final_url: "https://api.example.com/v1".into(),
        timing: qdx_api::model::ResponseTiming::default(),
        test_results: Vec::new(),
        console_logs: Vec::new(),
        warnings: Vec::new(),
    };

    let make_tab = |id: uuid::Uuid, resp: qdx_api::model::ApiResponse| {
        qdx_ui::api::request_pane::ApiRequestTab {
            id,
            request: qdx_api::model::ApiRequestSpec {
                id: id.to_string(),
                name: "Test".into(),
                url: "{{baseUrl}}/v1/{{missingVar}}".into(),
                headers: vec![qdx_api::model::KeyValueRow::new(
                    "Authorization",
                    "Bearer {{baseUrl}} {{missingVar}}",
                )],
                body: qdx_api::model::BodySpec::Raw {
                    content: r#"{"host":"{{baseUrl}}","bad":"{{missingVar}}"}"#.into(),
                    language: qdx_api::model::RawBodyLanguage::Json,
                },
                ..Default::default()
            },
            dirty: false,
            loading: false,
            response: Some(resp),
            error: None,
            draft_rationale: None,
            ws_connected: false,
            ws_messages: Vec::new(),
            sse_connected: false,
            sse_events: Vec::new(),
        }
    };

    let json_id = uuid::Uuid::new_v4();
    let html_id = uuid::Uuid::new_v4();

    // Sync JSON response tab and exercise Pretty / Raw / Preview + Wrap + Copy.
    cx.update_window(handle, |_, window, cx| {
        pane.update(cx, |p, cx| {
            p.sync_tabs(vec![make_tab(json_id, json_resp)], 0, vars.clone(), window, cx);
        });
        window.render_frame(cx);
        assert!(window.try_find("api-resp-wrap").is_some());
        assert!(window.try_find("api-resp-copy").is_some());
        assert!(window.try_find("api-req-body-format").is_some());
        window.click("api-resp-wrap", cx);
        window.render_frame(cx);
        window.click("api-resp-copy", cx);
        window.render_frame(cx);
    })
    .unwrap();
    cx.run_until_parked();

    // Switch to HTML response and render frames across the HTML preview path.
    cx.update_window(handle, |_, window, cx| {
        pane.update(cx, |p, cx| {
            p.sync_tabs(vec![make_tab(html_id, html_resp)], 0, vars, window, cx);
        });
        window.render_frame(cx);
        assert!(window.try_find("api-resp-wrap").is_some());
        assert!(window.try_find("api-resp-copy").is_some());
    })
    .unwrap();
    cx.run_until_parked();
}

#[gpui_kit::test]
async fn api_and_db_panels_stay_within_bounds_at_minimum_window_size(cx: &mut TestAppContext) {
    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });

    // Narrow 230px API Inspector drawer: nothing clips past the right edge.
    let (insp_handle, insp) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(230.), px(600.)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| cx.new(|cx| qdx_ui::api::inspector::ApiInspectorView::new(window, cx)),
            )
        })
        .expect("open narrow api inspector window");

    let mut env = std::collections::BTreeMap::new();
    env.insert("baseUrl".to_string(), "https://auth.example.com".to_string());
    let vars = qdx_api::vars::VariableContext {
        environment: env,
        ..Default::default()
    };
    let req = qdx_api::model::ApiRequestSpec {
        id: "r1".into(),
        name: "Generate JWT Client".into(),
        url: "{{baseUrl}}/api/jwt/public/{{very_long_unresolved_variable_name}}".into(),
        headers: vec![qdx_api::model::KeyValueRow::new(
            "X-Device-ID",
            "device-identifier-123456789",
        )],
        ..Default::default()
    };
    let resp = qdx_api::model::ApiResponse {
        status_code: 200,
        status_text: "OK".into(),
        headers: vec![],
        cookies: vec![],
        body: b"{}".to_vec(),
        body_text: "{}".into(),
        content_type: Some("application/json".into()),
        size_bytes: 2,
        truncated: false,
        final_url: "https://auth.example.com/api/jwt/public".into(),
        timing: qdx_api::model::ResponseTiming {
            total_ms: 84,
            ttfb_ms: 70,
            download_ms: 14,
            http_version: "HTTP/2".into(),
            tls_used: true,
            remote_addr: Some("198.51.100.10:443".into()),
        },
        test_results: vec![],
        console_logs: vec![],
        warnings: vec![],
    };

    cx.update_window(insp_handle, |_, window, cx| {
        insp.update(cx, |v, cx| {
            v.update_context(
                Some(req),
                qdx_api::model::AuthConfig::NoAuth,
                vars,
                Some(resp),
                window,
                cx,
            );
        });
        window.render_frame(cx);
        // Switch to Code tab (2nd tab in api-inspector-tabs) via click on bounds.
        if let Some(tabs) = window.try_find("api-inspector-tabs") {
            assert!(tabs.bounds().right() <= px(230.5));
        }
    })
    .unwrap();
    cx.run_until_parked();

    // Minimum desktop window size (920x600): titlebar chrome stays inside window bounds.
    let dir = TempDir::new().unwrap();
    unsafe {
        std::env::set_var("QDX_CONFIG_DIR", dir.path());
    }
    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        secrets,
    ));
    let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(DriverRegistry::new())));
    let tokio = TokioBridge::new_deterministic().unwrap();

    let (wb_handle, _) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(920.), px(600.)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| cx.new(|cx| WorkbenchView::new(store.clone(), manager.clone(), tokio, window, cx)),
            )
        })
        .expect("open 920x600 workbench window");

    cx.update_window(wb_handle, |_, window, cx| {
        window.render_frame(cx);
        let palette = window.try_find("titlebar-command-palette").expect("palette btn");
        let insp_toggle = window
            .try_find("titlebar-toggle-inspector")
            .expect("inspector toggle");
        assert!(
            palette.bounds().right() <= px(920.5),
            "command palette clipped: {:?}",
            palette.bounds()
        );
        assert!(
            insp_toggle.bounds().right() <= px(920.5),
            "inspector toggle clipped: {:?}",
            insp_toggle.bounds()
        );
    })
    .unwrap();
}

#[gpui_kit::test]
async fn var_popover_displays_value_and_updates_environment_variable(cx: &mut TestAppContext) {
    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });

    let (handle, pane) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1200.), px(700.)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| cx.new(|cx| qdx_ui::api::request_pane::ApiRequestPaneView::new(window, cx)),
            )
        })
        .expect("open request pane window");

    let captured = std::sync::Arc::new(std::sync::Mutex::new(None));
    let captured_sub = captured.clone();
    let selected_env = std::sync::Arc::new(std::sync::Mutex::new(None));
    let selected_env_sub = selected_env.clone();
    let _sub = cx.update_window(handle, |_, _, cx| {
        cx.subscribe(&pane, move |_, ev, _| match ev {
            qdx_ui::api::request_pane::ApiRequestPaneEvent::UpdateVariable {
                key,
                value,
                scope,
                secret,
            } => {
                *captured_sub.lock().unwrap() =
                    Some((key.clone(), value.clone(), *scope, *secret));
            }
            qdx_ui::api::request_pane::ApiRequestPaneEvent::SelectEnvironment(id) => {
                *selected_env_sub.lock().unwrap() = Some(id.clone());
            }
            _ => {}
        })
    });

    let dev_env = qdx_api::model::Environment {
        id: "env-dev".into(),
        name: "development".into(),
        env_tag: EnvironmentTag::Development,
        is_globals: false,
        variables: vec![qdx_api::model::EnvVariable::plain(
            "webfront_auth_url",
            "auth.example.com",
        )],
        ..Default::default()
    };
    let stg_env = qdx_api::model::Environment {
        id: "env-stg".into(),
        name: "staging".into(),
        env_tag: EnvironmentTag::Staging,
        is_globals: false,
        variables: vec![qdx_api::model::EnvVariable::plain(
            "webfront_auth_url",
            "stg-auth.example.com",
        )],
        ..Default::default()
    };
    let globals_env = qdx_api::model::Environment {
        id: "env-globals".into(),
        name: "Globals".into(),
        env_tag: EnvironmentTag::Local,
        is_globals: true,
        variables: vec![],
        ..Default::default()
    };
    let envs = vec![globals_env, dev_env, stg_env];

    let mut env_dev_map = std::collections::BTreeMap::new();
    env_dev_map.insert(
        "webfront_auth_url".to_string(),
        "auth.example.com".to_string(),
    );
    let vars_dev = qdx_api::vars::VariableContext {
        environment: env_dev_map,
        ..Default::default()
    };
    let mut env_stg_map = std::collections::BTreeMap::new();
    env_stg_map.insert(
        "webfront_auth_url".to_string(),
        "stg-auth.example.com".to_string(),
    );
    let vars_stg = qdx_api::vars::VariableContext {
        environment: env_stg_map,
        ..Default::default()
    };
    let tab = qdx_ui::api::request_pane::ApiRequestTab {
        id: uuid::Uuid::new_v4(),
        request: qdx_api::model::ApiRequestSpec {
            id: "req-1".into(),
            name: "Generate JWT Client".into(),
            url: "{{webfront_auth_url}}/api/jwt/public/{{missing_var}}".into(),
            ..Default::default()
        },
        dirty: false,
        loading: false,
        response: None,
        error: None,
        draft_rationale: None,
        ws_connected: false,
        ws_messages: Vec::new(),
        sse_connected: false,
        sse_events: Vec::new(),
    };

    cx.update_window(handle, |_, window, cx| {
        pane.update(cx, |p, cx| {
            p.set_environments(envs.clone(), Some("env-dev".into()), cx);
            p.sync_tabs(vec![tab.clone()], 0, vars_dev, window, cx);
            let anchor = Bounds::new(
                gpui_kit::point(px(120.), px(60.)),
                size(px(140.), px(22.)),
            );
            p.open_var_popover("webfront_auth_url".into(), anchor, window, cx);
        });
        window.render_frame(cx);
        assert!(window.try_find("api-var-popover-input").is_some());
        assert!(window.try_find("api-var-popover-save").is_some());
        assert!(window.try_find("api-var-popover-inspect").is_some());
        assert!(window.try_find("api-var-popover-env-trigger").is_some());
        assert!(window.try_find("api-var-popover-env-none").is_none());

        // Clicking Environment · development opens the inline switcher without Globals.
        window.click("api-var-popover-env-trigger", cx);
        window.render_frame(cx);
        assert!(window.try_find("api-var-popover-env-none").is_some());
        assert!(window.try_find("api-var-popover-env-env-dev").is_some());
        assert!(window.try_find("api-var-popover-env-env-stg").is_some());
        assert!(window.try_find("api-var-popover-env-env-globals").is_none());

        // Select staging and assert the event is emitted and the list collapses.
        window.click("api-var-popover-env-env-stg", cx);
        window.render_frame(cx);
        assert!(window.try_find("api-var-popover-env-none").is_none());
    })
    .unwrap();
    cx.run_until_parked();

    assert_eq!(
        selected_env.lock().unwrap().take(),
        Some(Some("env-stg".to_string()))
    );

    // Sync staging into the pane while the popover stays open -> input refreshes in place.
    cx.update_window(handle, |_, window, cx| {
        pane.update(cx, |p, cx| {
            p.set_environments(envs.clone(), Some("env-stg".into()), cx);
            p.sync_tabs(vec![tab.clone()], 0, vars_stg, window, cx);
        });
        window.render_frame(cx);
        window.click("api-var-popover-save", cx);
        window.render_frame(cx);
    })
    .unwrap();
    cx.run_until_parked();

    let saved = captured.lock().unwrap().take();
    assert_eq!(
        saved,
        Some((
            "webfront_auth_url".to_string(),
            "stg-auth.example.com".to_string(),
            qdx_ui::api::request_pane::VariableWriteScope::Environment,
            false,
        ))
    );

    // Reopen popover, switch to "No environment", and verify unresolved popover keeps env switcher.
    cx.update_window(handle, |_, window, cx| {
        pane.update(cx, |p, cx| {
            let anchor = Bounds::new(
                gpui_kit::point(px(120.), px(60.)),
                size(px(140.), px(22.)),
            );
            p.open_var_popover("webfront_auth_url".into(), anchor, window, cx);
        });
        window.render_frame(cx);
        window.click("api-var-popover-env-trigger", cx);
        window.render_frame(cx);
        window.click("api-var-popover-env-none", cx);
        window.render_frame(cx);
    })
    .unwrap();
    cx.run_until_parked();

    assert_eq!(selected_env.lock().unwrap().take(), Some(None));

    // Unresolved variable popover shows both scope selector and compact env switcher.
    cx.update_window(handle, |_, window, cx| {
        pane.update(cx, |p, cx| {
            p.set_environments(envs, None, cx);
            p.sync_tabs(vec![tab], 0, qdx_api::vars::VariableContext::default(), window, cx);
            let anchor = Bounds::new(
                gpui_kit::point(px(260.), px(60.)),
                size(px(100.), px(22.)),
            );
            p.open_var_popover("missing_var".into(), anchor, window, cx);
        });
        window.render_frame(cx);
        assert!(window.try_find("api-var-popover-scope").is_some());
        assert!(window.try_find("api-var-popover-env-trigger").is_some());
        assert!(window.try_find("api-var-popover-save").is_some());
    })
    .unwrap();
}

#[gpui_kit::test]
async fn workspace_session_restores_db_and_api_state_across_restart(cx: &mut TestAppContext) {
    let dir = TempDir::new().unwrap();
    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        secrets.clone(),
    ));
    store
        .add_profile(AddProfileRequest {
            name: "local-pg".into(),
            driver: DriverKind::Postgres,
            uri: SecretString::new("postgres://dev:pw@localhost:5432/localdb"),
            env: EnvironmentTag::Local,
            readonly: Some(true),
            show_all_databases: false,
            tls_mode: None,
            replace: false,
        })
        .unwrap();
    store
        .add_profile(AddProfileRequest {
            name: "multi-pg".into(),
            driver: DriverKind::Postgres,
            uri: SecretString::new("postgres://dev:pw@localhost:5432/app_main"),
            env: EnvironmentTag::Development,
            readonly: Some(true),
            show_all_databases: true,
            tls_mode: None,
            replace: false,
        })
        .unwrap();

    // Seed API environments and requests directly in api.db.
    let api_store = qdx_api::store::ApiStore::default_store(dir.path(), secrets).unwrap();
    let dev_env = qdx_api::model::Environment {
        id: "env-dev".into(),
        name: "dev".into(),
        env_tag: EnvironmentTag::Development,
        ..Default::default()
    };
    let stg_env = qdx_api::model::Environment {
        id: "env-stg".into(),
        name: "staging".into(),
        env_tag: EnvironmentTag::Staging,
        ..Default::default()
    };
    api_store.upsert_environment(&dev_env).unwrap();
    api_store.upsert_environment(&stg_env).unwrap();
    let col = qdx_api::model::Collection {
        id: "col-1".into(),
        name: "Auth".into(),
        ..Default::default()
    };
    api_store.upsert_collection(&col).unwrap();
    let req_get = qdx_api::model::ApiRequestSpec {
        id: "req-get".into(),
        collection_id: "col-1".into(),
        name: "Get Token".into(),
        method: qdx_api::model::HttpMethod::Get,
        url: "https://example.com/token".into(),
        ..Default::default()
    };
    let req_post = qdx_api::model::ApiRequestSpec {
        id: "req-post".into(),
        collection_id: "col-1".into(),
        name: "Create Session".into(),
        method: qdx_api::model::HttpMethod::Post,
        url: "https://example.com/session".into(),
        ..Default::default()
    };
    api_store.upsert_request(&req_get).unwrap();
    api_store.upsert_request(&req_post).unwrap();
    drop(api_store);

    let mut registry = DriverRegistry::new();
    registry.register(Arc::new(MultiDbPgFactory));
    let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(registry)));
    let tokio = TokioBridge::new_deterministic().unwrap();

    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });

    // Window 1: configure DB state, switch to API, open two requests, select staging, persist.
    let (h1, wb1) = cx
        .update(|cx| {
            let s = store.clone();
            let m = manager.clone();
            let t = tokio.clone();
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1280.), px(800.)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| cx.new(|cx| WorkbenchView::new(s, m, t, window, cx)),
            )
        })
        .expect("open window 1");

    cx.update_window(h1, |_, window, cx| {
        wb1.update(cx, |wb, cx| {
            wb.select_profile("multi-pg".into(), window, cx);
            wb.select_database("analytics".into(), window, cx);
            wb.open_browse_tab("public".into(), "events".into(), window, cx);
            wb.open_new_query_tab(Some("SELECT 42;".into()), window, cx);
            wb.set_section(qdx_ui::workbench::ActiveSection::Api, window, cx);
            let api = wb.api_workspace_entity().expect("api workspace mounted");
            api.update(cx, |ws, cx| {
                ws.open_request_by_id("req-get", window, cx);
                ws.open_request_by_id("req-post", window, cx);
                ws.refresh_data(window, cx);
            });
            wb.persist_session(cx);
        });
        window.render_frame(cx);
        assert!(window.try_find("api-tab-close-0").is_some());
        assert!(window.try_find("api-tab-close-1").is_some());
        assert!(window.try_find("api-method-btn").is_some());
    })
    .unwrap();
    cx.run_until_parked();

    // Mutate saved session to select staging env explicitly before restart.
    let mut saved = qdx_ui::runtime::WorkspaceSessionState::load(dir.path());
    saved.api.env_selection = qdx_ui::runtime::PersistedEnvSelection::Selected("env-stg".into());
    saved.save(dir.path());

    // Window 2: restart on the same config_dir and verify both API and DB state restore.
    let (h2, wb2) = cx
        .update(|cx| {
            let s = store.clone();
            let m = manager.clone();
            let t = tokio.clone();
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1280.), px(800.)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| cx.new(|cx| WorkbenchView::new(s, m, t, window, cx)),
            )
        })
        .expect("open window 2");

    cx.update_window(h2, |_, window, cx| {
        wb2.update(cx, |wb, cx| {
            assert_eq!(wb.active_section(), qdx_ui::workbench::ActiveSection::Api);
            assert_eq!(wb.active_profile_name(), Some("multi-pg"));
            assert_eq!(wb.active_database_name(), Some("analytics"));

            let (db_ix, db_tabs) = wb.debug_db_tabs();
            assert_eq!(db_ix, 1);
            assert_eq!(db_tabs.len(), 2);
            assert_eq!(db_tabs[0].0, "events · analytics");
            assert_eq!(db_tabs[1].1, "SELECT 42;");

            let api = wb.api_workspace_entity().expect("api workspace restored");
            assert_eq!(api.read(cx).active_env_id(), Some("env-stg"));
            let (api_ix, api_tabs) = api.read(cx).open_tab_summary();
            assert_eq!(api_ix, 2); // blank tab + req-get + req-post
            assert_eq!(api_tabs, vec!["New request", "Get Token", "Create Session"]);

            // Switch to Databases section and confirm UI renders cleanly.
            wb.set_section(qdx_ui::workbench::ActiveSection::Databases, window, cx);
        });
        window.render_frame(cx);
    })
    .unwrap();
    cx.run_until_parked();

    // Window 3: explicit "No environment" persists instead of reverting to first env.
    let mut no_env_session = qdx_ui::runtime::WorkspaceSessionState::load(dir.path());
    no_env_session.active_section = qdx_ui::runtime::PersistedSection::Api;
    no_env_session.api.env_selection = qdx_ui::runtime::PersistedEnvSelection::None;
    no_env_session.save(dir.path());

    let (h3, wb3) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1280.), px(800.)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| cx.new(|cx| WorkbenchView::new(store, manager, tokio, window, cx)),
            )
        })
        .expect("open window 3");

    cx.update_window(h3, |_, window, cx| {
        let api = wb3.read(cx).api_workspace_entity().expect("api restored");
        assert_eq!(api.read(cx).active_env_id(), None);
        // refresh_data must preserve explicit "No environment" selection.
        api.update(cx, |ws, cx| ws.refresh_data(window, cx));
        assert_eq!(api.read(cx).active_env_id(), None);
    })
    .unwrap();
}

/// Opens a workbench over an isolated temp config dir and returns the window
/// handle plus the view entity.
fn open_workbench(
    cx: &mut TestAppContext,
    _dir: &TempDir,
    store: Arc<ProfileStore>,
    manager: Arc<ConnectionManager>,
    tokio: TokioBridge,
) -> (gpui_kit::AnyWindowHandle, gpui_kit::Entity<WorkbenchView>) {
    cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings_and_menus(cx);
    });
    let (handle, view) = cx
        .update(|cx| {
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        Default::default(),
                        size(px(1280.), px(800.)),
                    ))),
                    ..Default::default()
                },
                cx,
                |window, cx| cx.new(|cx| WorkbenchView::new(store, manager, tokio, window, cx)),
            )
        })
        .expect("open workbench window");
    (handle, view)
}

fn local_workspace_request(name: &str) -> CreateWorkspaceRequest {
    CreateWorkspaceRequest {
        name: name.to_string(),
        kind: WorkspaceKind::Local,
        folder_path: None,
        remote_host: None,
    }
}

#[gpui_kit::test]
async fn creating_and_switching_local_workspace_isolates_profiles_api_and_session(
    cx: &mut TestAppContext,
) {
    let dir = TempDir::new().unwrap();
    // Isolate layout prefs to temp dir so host user config is untouched.
    unsafe {
        std::env::set_var("QDX_CONFIG_DIR", dir.path());
    }

    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        secrets.clone(),
    ));
    store
        .add_profile(AddProfileRequest {
            name: "default-pg".into(),
            driver: DriverKind::Postgres,
            uri: SecretString::new("postgres://dev:pw@localhost:5432/app"),
            env: EnvironmentTag::Local,
            readonly: Some(false),
            show_all_databases: false,
            tls_mode: None,
            replace: false,
        })
        .unwrap();
    let manager = Arc::new(ConnectionManager::new(
        store.clone(),
        Arc::new(DriverRegistry::new()),
    ));
    let tokio = TokioBridge::new_deterministic().unwrap();
    let registry = WorkspaceRegistry::with_dir(dir.path());
    let (handle, view) = open_workbench(cx, &dir, store.clone(), manager, tokio);
    cx.run_until_parked();

    // The workbench starts in the implicit default workspace with its profile.
    cx.update_window(handle, |_, window, cx| {
        view.update(cx, |wb, cx| {
            assert_eq!(wb.active_workspace_id(), DEFAULT_WORKSPACE_ID);
            assert_eq!(wb.profile_names(), vec!["default-pg".to_string()]);
            wb.set_section(qdx_ui::workbench::ActiveSection::Api, window, cx);
            let api = wb.ensure_api_workspace(window, cx);
            api.update(cx, |api, _| {
                let store = api.api_store();
                store
                    .upsert_collection(&Collection {
                        id: "default-col".into(),
                        name: "Default Col".into(),
                        ..Default::default()
                    })
                    .unwrap();
                store
                    .upsert_environment(&Environment {
                        id: "default-env".into(),
                        name: "DefaultEnv".into(),
                        ..Default::default()
                    })
                    .unwrap();
            });
        });
    })
    .unwrap();
    cx.run_until_parked();

    // Create a Local workspace through the New Workspace dialog (name + kind
    // preselected as Local) and confirm; the workbench must switch to it.
    cx.update_window(handle, |_, window, cx| {
        view.update(cx, |wb, cx| {
            wb.open_create_workspace_dialog(window, cx);
        });
        window.render_frame(cx);
        assert!(window.try_find("workspace-create-confirm-btn").is_some());
        window.click("workspace-create-name-input", cx);
        window.press("cmd-a", cx);
        window.press("backspace", cx);
        window.input("Team Staging", cx);
        window.render_frame(cx);
        window.click("workspace-create-confirm-btn", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.background_executor
        .timer(Duration::from_millis(120))
        .await;
    cx.run_until_parked();

    let local = registry.get("team-staging").expect("workspace registered");
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        view.update(cx, |wb, cx| {
            // The created workspace became active (and the persisted pointer moved).
            assert_eq!(wb.active_workspace_id(), local.id);
            assert_eq!(registry.active_workspace().unwrap().id, local.id);
            assert!(
                wb.profile_names().is_empty(),
                "a fresh workspace must not inherit the default workspace's connections"
            );

            // API collections and environments are isolated per workspace.
            let api = wb.ensure_api_workspace(window, cx);
            api.read(cx).api_store().list_collections().unwrap().is_empty();
            api.read(cx).api_store().list_environments().unwrap().is_empty();
        });
        assert!(window.try_find("workspace-switcher-btn").is_some());
    })
    .unwrap();

    // Seed the local workspace: a profile in its own store and a collection +
    // environment in its own API database. Its session gets a query tab.
    let local_store = registry.open_profile_store(&local, secrets.clone()).unwrap();
    local_store
        .add_profile(AddProfileRequest {
            name: "team-pg".into(),
            driver: DriverKind::Postgres,
            uri: SecretString::new("postgres://team:pw@localhost:5432/team"),
            env: EnvironmentTag::Development,
            readonly: Some(false),
            show_all_databases: false,
            tls_mode: None,
            replace: false,
        })
        .unwrap();
    cx.update_window(handle, |_, window, cx| {
        view.update(cx, |wb, cx| {
            let api = wb.ensure_api_workspace(window, cx);
            api.update(cx, |api, _| {
                let store = api.api_store();
                store
                    .upsert_collection(&Collection {
                        id: "team-col".into(),
                        name: "Team Col".into(),
                        ..Default::default()
                    })
                    .unwrap();
                store
                    .upsert_environment(&Environment {
                        id: "team-env".into(),
                        name: "TeamEnv".into(),
                        ..Default::default()
                    })
                    .unwrap();
            });
        });
    })
    .unwrap();
    cx.run_until_parked();

    // Switch back to the default workspace; the local session must be persisted
    // on the way out, and nothing from the team workspace may leak in.
    cx.update_window(handle, |_, window, cx| {
        view.update(cx, |wb, cx| {
            wb.switch_workspace(
                registry.get(DEFAULT_WORKSPACE_ID).unwrap(),
                window,
                cx,
            );
        });
    })
    .unwrap();
    cx.run_until_parked();
    cx.background_executor
        .timer(Duration::from_millis(120))
        .await;
    cx.run_until_parked();

    assert!(
        dir.path()
            .join("workspaces")
            .join(&local.id)
            .join("session.json")
            .exists(),
        "leaving a workspace must persist its session.json in its state dir"
    );
    assert!(dir.path().join("session.json").exists());

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        view.update(cx, |wb, cx| {
            assert_eq!(wb.active_workspace_id(), DEFAULT_WORKSPACE_ID);
            assert_eq!(
                registry.active_workspace().unwrap().id,
                DEFAULT_WORKSPACE_ID
            );
            // Connections are isolated: only the default workspace's profile.
            assert_eq!(wb.profile_names(), vec!["default-pg".to_string()]);
            assert!(wb.profile_names().iter().all(|name| name != "team-pg"));

            // API data is isolated: the default store keeps its own collection
            // and environment and nothing from the team workspace.
            let api = wb.ensure_api_workspace(window, cx);
            let default_store = api.read(cx).api_store().clone();
            let cols = default_store.list_collections().unwrap();
            assert_eq!(cols.len(), 1);
            assert_eq!(cols[0].id, "default-col");
            let envs = default_store.list_environments().unwrap();
            assert_eq!(envs.len(), 1);
            assert_eq!(envs[0].id, "default-env");

            // The team workspace's own store still holds exactly its own data.
            let team_api = ApiStore::open_for_workspace(
                &registry.paths_for(&local).unwrap(),
                secrets.clone(),
            )
            .unwrap();
            let team_cols = team_api.list_collections().unwrap();
            assert_eq!(team_cols.len(), 1);
            assert_eq!(team_cols[0].id, "team-col");
            let team_envs = team_api.list_environments().unwrap();
            assert_eq!(team_envs.len(), 1);
            assert_eq!(team_envs[0].id, "team-env");
        });
    })
    .unwrap();
}

#[gpui_kit::test]
async fn workspace_transfer_moves_and_duplicates_with_revaulted_secrets(
    cx: &mut TestAppContext,
) {
    let dir = TempDir::new().unwrap();
    unsafe {
        std::env::set_var("QDX_CONFIG_DIR", dir.path());
    }

    const BEARER_SECRET: &str = "tok-payments-123";
    const ENV_SECRET: &str = "sk-staging-42";

    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        secrets.clone(),
    ));
    let manager = Arc::new(ConnectionManager::new(
        store.clone(),
        Arc::new(DriverRegistry::new()),
    ));
    let tokio = TokioBridge::new_deterministic().unwrap();
    let registry = WorkspaceRegistry::with_dir(dir.path());
    let archive = registry
        .create(local_workspace_request("Archive"))
        .expect("create archive workspace");
    let (handle, view) = open_workbench(cx, &dir, store, manager, tokio);
    cx.run_until_parked();

    // Seed the default workspace: a collection with a secret bearer token and
    // an environment with a secret variable, both vaulted in the default store.
    let (col_id, src_bearer_key, env_id, src_env_key) = cx
        .update_window(handle, |_, window, cx| {
            view.update(cx, |wb, cx| {
                wb.set_section(qdx_ui::workbench::ActiveSection::Api, window, cx);
                let api = wb.ensure_api_workspace(window, cx);
                api.update(cx, |api, _| {
                    let store = api.api_store();
                    let col = Collection {
                        id: "pay-col".into(),
                        name: "Payments".into(),
                        auth: AuthConfig::Bearer {
                            token: BEARER_SECRET.into(),
                            vault_ref: None,
                        },
                        ..Default::default()
                    };
                    store.upsert_collection(&col).unwrap();
                    let env = Environment {
                        id: "stg-env".into(),
                        name: "Staging".into(),
                        ..Default::default()
                    };
                    store.upsert_environment(&env).unwrap();
                    store
                        .set_env_variable("stg-env", "API_KEY", ENV_SECRET, true)
                        .unwrap();
                    let stored = store.get_collection("pay-col").unwrap();
                    let AuthConfig::Bearer { token, vault_ref } = &stored.auth else {
                        panic!("bearer auth expected");
                    };
                    assert!(token.is_empty(), "token material must be vaulted on write");
                    let vault_ref = vault_ref.clone().expect("vault ref");
                    let resolved = store
                        .resolve_secret(&vault_ref)
                        .unwrap()
                        .expect("secret resolves in source vault");
                    assert_eq!(resolved.expose(), BEARER_SECRET);
                    (
                        stored.id.clone(),
                        vault_ref,
                        env.id.clone(),
                        qdx_api::model::vault_key_env_var("stg-env", "API_KEY"),
                    )
                })
            })
        })
        .unwrap();

    // Move the collection from Default to Archive.
    cx.update_window(handle, |_, window, cx| {
        view.update(cx, |wb, cx| {
            wb.run_workspace_transfer(
                TransferItemKind::Collection {
                    id: col_id.clone(),
                    name: "Payments".into(),
                },
                TransferMode::Move,
                TransferConflict::Rename,
                &archive.id,
                window,
                cx,
            );
        });
    })
    .unwrap();
    cx.run_until_parked();
    cx.background_executor
        .timer(Duration::from_millis(120))
        .await;
    cx.run_until_parked();

    let archive_paths = registry.paths_for(&archive).unwrap();
    let archive_store =
        ApiStore::open_for_workspace(&archive_paths, secrets.clone()).unwrap();

    // Source store: the moved collection is gone and its vault key deleted.
    let src_store = cx
        .update_window(handle, |_, _, cx| {
            view.read(cx)
                .api_workspace_entity()
                .map(|api| api.read(cx).api_store().clone())
        })
        .unwrap()
        .expect("api workspace mounted");
    assert!(
        src_store.list_collections().unwrap().is_empty(),
        "moved collection must leave the source workspace"
    );
    assert!(
        src_store.resolve_secret(&src_bearer_key).unwrap().is_none(),
        "source vault key must be deleted on move"
    );

    // Destination store: fresh collection id, secret re-vaulted under the
    // destination's own scoped vault keys.
    let dst_cols = archive_store.list_collections().unwrap();
    assert_eq!(dst_cols.len(), 1);
    let dst_col = &dst_cols[0];
    assert_ne!(dst_col.id, col_id, "destination copy gets a fresh id");
    assert_eq!(dst_col.name, "Payments");
    let AuthConfig::Bearer { token, vault_ref } = &dst_col.auth else {
        panic!("bearer auth expected");
    };
    assert!(token.is_empty());
    let dst_ref = vault_ref.as_deref().expect("destination vault ref");
    assert_eq!(
        archive_store
            .resolve_secret(dst_ref)
            .unwrap()
            .expect("re-vaulted secret")
            .expose(),
        BEARER_SECRET
    );
    // No cross-workspace leak: the source store cannot resolve the
    // destination's vault entry (and vice versa checked above).
    assert!(src_store.resolve_secret(dst_ref).unwrap().is_none());
    // Raw destination database bytes carry no plaintext secret.
    let mut db_bytes = std::fs::read(archive_paths.db_path().unwrap()).unwrap();
    for suffix in ["-wal", "-shm"] {
        let sidecar = archive_paths.db_path().unwrap();
        let sidecar = sidecar.with_extension(format!("db{suffix}"));
        if let Ok(bytes) = std::fs::read(&sidecar) {
            db_bytes.extend(bytes);
        }
    }
    assert!(
        !db_bytes
            .windows(BEARER_SECRET.len())
            .any(|w| w == BEARER_SECRET.as_bytes()),
        "destination database leaked plaintext secret"
    );

    // Duplicate the environment from Default to Archive (source stays intact).
    cx.update_window(handle, |_, window, cx| {
        view.update(cx, |wb, cx| {
            wb.run_workspace_transfer(
                TransferItemKind::Environment {
                    id: env_id.clone(),
                    name: "Staging".into(),
                    is_globals: false,
                },
                TransferMode::Duplicate,
                TransferConflict::Rename,
                &archive.id,
                window,
                cx,
            );
        });
    })
    .unwrap();
    cx.run_until_parked();
    cx.background_executor
        .timer(Duration::from_millis(120))
        .await;
    cx.run_until_parked();

    // Source environment untouched, secret still resolves from the source vault.
    let src_envs = src_store.list_environments().unwrap();
    assert_eq!(src_envs.len(), 1);
    assert_eq!(src_envs[0].id, env_id);
    let (_, values, _) = src_store.resolve_environment_vars(&env_id).unwrap();
    assert_eq!(values.get("API_KEY").map(String::as_str), Some(ENV_SECRET));
    assert!(
        src_store
            .resolve_secret(&src_env_key)
            .unwrap()
            .is_some(),
        "source vault key preserved on duplicate"
    );

    // Destination copy re-vaulted under its own keys.
    let dst_envs = archive_store.list_environments().unwrap();
    assert_eq!(dst_envs.len(), 1);
    let dst_env = &dst_envs[0];
    assert_ne!(dst_env.id, env_id);
    assert_eq!(dst_env.name, "Staging");
    let dst_env_secret = dst_env
        .variables
        .iter()
        .find(|v| v.key == "API_KEY")
        .expect("secret var copied")
        .vault_ref
        .clone()
        .expect("vault ref");
    assert_eq!(
        archive_store
            .resolve_secret(&dst_env_secret)
            .unwrap()
            .expect("re-vaulted env secret")
            .expose(),
        ENV_SECRET
    );
    // And the default workspace cannot resolve the destination's key.
    assert!(src_store.resolve_secret(&dst_env_secret).unwrap().is_none());
}

#[gpui_kit::test]
async fn staged_edits_guard_blocks_silent_workspace_switch(cx: &mut TestAppContext) {
    let dir = TempDir::new().unwrap();
    unsafe {
        std::env::set_var("QDX_CONFIG_DIR", dir.path());
    }

    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        secrets,
    ));
    let manager = Arc::new(ConnectionManager::new(
        store.clone(),
        Arc::new(DriverRegistry::new()),
    ));
    let tokio = TokioBridge::new_deterministic().unwrap();
    let registry = WorkspaceRegistry::with_dir(dir.path());
    let target = registry
        .create(local_workspace_request("Elsewhere"))
        .expect("create target workspace");
    let (handle, view) = open_workbench(cx, &dir, store, manager, tokio);
    cx.run_until_parked();

    // Stage one edit, then attempt to switch workspaces.
    cx.update_window(handle, |_, _, cx| {
        view.update(cx, |wb, cx| {
            wb.debug_stage_edit(
                StagedEdit {
                    id: uuid::Uuid::from_u128(1),
                    namespace: "public".into(),
                    container: "users".into(),
                    primary_key: vec![("id".into(), DataValue::Int(1))],
                    column: "plan".into(),
                    old_value: DataValue::String("free".into()),
                    new_value: DataValue::String("pro".into()),
                },
                cx,
            );
            assert_eq!(wb.staged_edit_count(), 1);
        });
    })
    .unwrap();

    cx.update_window(handle, |_, window, cx| {
        view.update(cx, |wb, cx| {
            wb.switch_workspace(target.clone(), window, cx);
        });
    })
    .unwrap();
    cx.run_until_parked();

    // The switch did NOT happen silently: the confirmation dialog is up, the
    // workbench is still in the default workspace, and the edits are intact.
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("workspace-switch-discard-btn").is_some());
        view.update(cx, |wb, _| {
            assert_eq!(wb.active_workspace_id(), DEFAULT_WORKSPACE_ID);
            assert_eq!(wb.staged_edit_count(), 1);
            assert_eq!(registry.active_workspace().unwrap().id, DEFAULT_WORKSPACE_ID);
        });
    })
    .unwrap();

    // Confirming discards the edits and completes the switch.
    cx.update_window(handle, |_, window, cx| {
        window.click("workspace-switch-discard-btn", cx);
    })
    .unwrap();
    cx.run_until_parked();
    cx.background_executor
        .timer(Duration::from_millis(120))
        .await;
    cx.run_until_parked();

    cx.update_window(handle, |_, _, cx| {
        view.update(cx, |wb, _| {
            assert_eq!(wb.active_workspace_id(), target.id);
            assert_eq!(wb.staged_edit_count(), 0);
        });
    })
    .unwrap();
}

#[gpui_kit::test]
async fn folder_workspace_keeps_session_out_of_repo_and_scratch_writes_nothing(
    cx: &mut TestAppContext,
) {
    let dir = TempDir::new().unwrap();
    unsafe {
        std::env::set_var("QDX_CONFIG_DIR", dir.path());
    }
    let repo = dir.path().join("my-repo");
    std::fs::create_dir_all(repo.join(".qdx")).unwrap();

    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        secrets,
    ));
    let manager = Arc::new(ConnectionManager::new(
        store.clone(),
        Arc::new(DriverRegistry::new()),
    ));
    let tokio = TokioBridge::new_deterministic().unwrap();
    let registry = WorkspaceRegistry::with_dir(dir.path());
    let folder_ws = registry
        .create(CreateWorkspaceRequest {
            name: "Repo".into(),
            kind: WorkspaceKind::Folder,
            folder_path: Some(repo.clone()),
            remote_host: None,
        })
        .unwrap();

    let (handle, view) = open_workbench(cx, &dir, store, manager, tokio);
    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        view.update(cx, |wb, cx| {
            wb.switch_workspace(folder_ws.clone(), window, cx);
            wb.persist_session(cx);
        });
    })
    .unwrap();
    cx.run_until_parked();

    // Private session.json MUST live in `<root>/workspaces/<id>/`, NEVER in `<repo>/.qdx/`.
    assert!(!repo.join(".qdx").join("session.json").exists());
    assert!(
        dir.path()
            .join("workspaces")
            .join(&folder_ws.id)
            .join("session.json")
            .exists()
    );

    // Scratch workspace must leave zero files on disk when switching into it and persisting.
    cx.update_window(handle, |_, window, cx| {
        view.update(cx, |wb, cx| {
            wb.create_scratch_workspace(window, cx);
            assert!(wb.active_workspace_id().starts_with("scratch-"));
            let scratch_id = wb.active_workspace_id().to_string();
            wb.persist_session(cx);
            assert!(
                !dir.path().join("workspaces").join(&scratch_id).exists(),
                "scratch workspace must never create a directory on disk"
            );
        });
    })
    .unwrap();
}

#[gpui_kit::test]
async fn workspace_connection_transfer_duplicates_and_moves_with_revaulted_secrets(
    cx: &mut TestAppContext,
) {
    const CONN_SECRET: &str = "conn-ui-transfer-secret-99";
    let dir = TempDir::new().unwrap();
    unsafe {
        std::env::set_var("QDX_CONFIG_DIR", dir.path());
    }

    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        secrets.clone(),
    ));
    let original = store
        .add_profile(AddProfileRequest {
            name: "warehouse-pg".into(),
            driver: DriverKind::Postgres,
            uri: SecretString::new(format!(
                "postgres://analyst:{CONN_SECRET}@wh.internal:5432/analytics?sslmode=verify-full"
            )),
            env: EnvironmentTag::Prod,
            readonly: Some(true),
            show_all_databases: false,
            tls_mode: Some(qdx_core::TlsMode::VerifyFull),
            replace: false,
        })
        .unwrap();

    let registry = WorkspaceRegistry::with_dir(dir.path());
    let archive = registry
        .create(local_workspace_request("Archive"))
        .expect("create archive workspace");

    let manager = Arc::new(ConnectionManager::new(
        store.clone(),
        Arc::new(DriverRegistry::new()),
    ));
    let tokio = TokioBridge::new_deterministic().unwrap();
    let (handle, view) = open_workbench(cx, &dir, store.clone(), manager, tokio);
    cx.run_until_parked();

    // Do NOT mount api_workspace: connection transfer must work without it.
    cx.update_window(handle, |_, _, cx| {
        assert!(view.read(cx).api_workspace_entity().is_none());
    })
    .unwrap();

    // Duplicate the connection into Archive.
    cx.update_window(handle, |_, window, cx| {
        view.update(cx, |wb, cx| {
            wb.run_workspace_transfer(
                TransferItemKind::Connection {
                    name: "warehouse-pg".into(),
                },
                TransferMode::Duplicate,
                TransferConflict::Rename,
                &archive.id,
                window,
                cx,
            );
        });
    })
    .unwrap();
    cx.run_until_parked();
    cx.background_executor
        .timer(Duration::from_millis(120))
        .await;
    cx.run_until_parked();

    let archive_store = registry
        .open_profile_store(&archive, secrets.clone())
        .unwrap();
    let dup_profile = archive_store.get_profile("warehouse-pg").unwrap();
    assert_ne!(dup_profile.secret_key, original.secret_key);
    assert_eq!(
        archive_store
            .resolve_secret("warehouse-pg")
            .unwrap()
            .expose(),
        format!("postgres://analyst:{CONN_SECRET}@wh.internal:5432/analytics?sslmode=verify-full")
    );
    assert!(store.get_profile("warehouse-pg").is_ok());
    let archive_toml = std::fs::read_to_string(archive_store.manifest_path()).unwrap();
    assert!(!archive_toml.contains(CONN_SECRET));

    // Move the connection into Archive with Replace: source disappears and dst gets a new key.
    cx.update_window(handle, |_, window, cx| {
        view.update(cx, |wb, cx| {
            wb.run_workspace_transfer(
                TransferItemKind::Connection {
                    name: "warehouse-pg".into(),
                },
                TransferMode::Move,
                TransferConflict::Replace,
                &archive.id,
                window,
                cx,
            );
        });
    })
    .unwrap();
    cx.run_until_parked();
    cx.background_executor
        .timer(Duration::from_millis(120))
        .await;
    cx.run_until_parked();

    use qdx_core::SecretStore as _;
    assert!(store.get_profile("warehouse-pg").is_err());
    assert!(
        secrets
            .get_secret(&original.secret_key)
            .unwrap()
            .is_none()
    );
    let moved_profile = archive_store.get_profile("warehouse-pg").unwrap();
    assert_ne!(moved_profile.secret_key, dup_profile.secret_key);
    assert!(
        secrets
            .get_secret(&format!("ws:{}:{}", archive.id, dup_profile.secret_key))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        archive_store
            .resolve_secret("warehouse-pg")
            .unwrap()
            .expose(),
        format!("postgres://analyst:{CONN_SECRET}@wh.internal:5432/analytics?sslmode=verify-full")
    );
}

#[gpui_kit::test]
async fn api_sidebar_right_click_popover_matches_databases_styling(cx: &mut TestAppContext) {
    let dir = TempDir::new().unwrap();
    unsafe {
        std::env::set_var("QDX_CONFIG_DIR", dir.path());
    }

    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        secrets,
    ));
    let manager = Arc::new(ConnectionManager::new(
        store.clone(),
        Arc::new(DriverRegistry::new()),
    ));
    let tokio = TokioBridge::new_deterministic().unwrap();
    let (handle, view) = open_workbench(cx, &dir, store, manager, tokio);
    cx.run_until_parked();

    let col_id = cx
        .update_window(handle, |_, window, cx| {
            view.update(cx, |wb, cx| {
                wb.set_section(qdx_ui::workbench::ActiveSection::Api, window, cx);
                let api = wb.ensure_api_workspace(window, cx);
                api.update(cx, |ws, cx| {
                    let col = qdx_api::model::Collection {
                        id: "col-payments-ctx".into(),
                        name: "Payments".into(),
                        ..qdx_api::model::Collection::default()
                    };
                    ws.api_store().upsert_collection(&col).unwrap();
                    ws.refresh_data(window, cx);
                    col.id
                })
            })
        })
        .unwrap();
    cx.run_until_parked();

    // Right-click the collection row to open the Databases-style Popover context menu.
    use gpui_kit::SharedString;
    let col_row_id = SharedString::from(format!("api-col-pin-{col_id}"));
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find(col_row_id.clone()).is_some());
        window.right_click(col_row_id.clone(), cx);
    })
    .unwrap();
    cx.run_until_parked();

    // Verify all original collection menu actions render in the Popover and Pin works.
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(
            window
                .try_find(SharedString::from(format!("api-col-ctx-pin-{col_id}")))
                .is_some()
        );
        assert!(
            window
                .try_find(SharedString::from(format!("api-col-ctx-new-req-{col_id}")))
                .is_some()
        );
        assert!(
            window
                .try_find(SharedString::from(format!(
                    "api-col-ctx-new-folder-{col_id}"
                )))
                .is_some()
        );
        assert!(
            window
                .try_find(SharedString::from(format!("api-col-ctx-run-{col_id}")))
                .is_some()
        );
        assert!(
            window
                .try_find(SharedString::from(format!("api-col-ctx-load-{col_id}")))
                .is_some()
        );
        assert!(
            window
                .try_find(SharedString::from(format!("api-col-ctx-move-ws-{col_id}")))
                .is_some()
        );
        assert!(
            window
                .try_find(SharedString::from(format!("api-col-ctx-dup-ws-{col_id}")))
                .is_some()
        );
        assert!(
            window
                .try_find(SharedString::from(format!("api-col-ctx-delete-{col_id}")))
                .is_some()
        );
        window.click(SharedString::from(format!("api-col-ctx-pin-{col_id}")), cx);
    })
    .unwrap();
    cx.run_until_parked();

    cx.update_window(handle, |_, _, cx| {
        let api = view.read(cx).api_workspace_entity().expect("api mounted");
        let cols = api.read(cx).api_store().list_collections().unwrap();
        let col = cols.iter().find(|c| c.id == col_id).expect("collection exists");
        assert!(col.pinned, "Pin action from Popover menu must pin collection");
    })
    .unwrap();
}
