use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use gpui_kit::test::TestWindowExt;
use gpui_kit::{
    AppContext, Bounds, ScrollDelta, TestAppContext, WindowBounds, WindowOptions, point, px, size,
};
use qdx_core::{
    AddProfileRequest, BrowseRequest, ColumnMeta, ConnectionHealth, ConnectionManager,
    ConnectionProfile, ContainerKind, ContainerNode, CreateDraftRequest, DataValue, DatabaseDriver,
    DraftStatus, DraftStore, DriverCapabilities, DriverFactory, DriverKind, DriverRegistry,
    EnvironmentTag, ExecutionPolicy, ExplainNode, ExplainPlan, FieldInfo, JoinSuggestion,
    MemorySecretStore, MutationResult, NamespaceKind, NamespaceNode, ObjectSchema, ObjectStats,
    ProfileStore, QueryResult, QueryResultKind, Result, SchemaTree, SecretString, StagedEdit,
    TabularResult,
};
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
