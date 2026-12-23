use std::fs::File;
use std::hint::black_box;
use std::io::BufWriter;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use mongodb::bson::{Bson, Document, doc, oid::ObjectId};
use qdx_cli::format::{OutputFormat, write_query_results};
use qdx_core::{
    ActivityLogStore, AddProfileRequest, BrowseRequest, ColumnMeta, ConnectionHealth,
    ConnectionManager, ConnectionProfile, ContainerKind, ContainerNode, DataValue, DatabaseDriver,
    DriverCapabilities, DriverFactory, DriverKind, DriverRegistry, EnvironmentTag, ExecutionPolicy,
    ExplainNode, ExplainPlan, FieldInfo, HistoryStore, JoinSuggestion, MemorySecretStore,
    MutationResult, NamespaceKind, NamespaceNode, ObjectSchema, ObjectStats, ProfileStore,
    QueryResult, QueryResultKind, Result, SchemaTree, SecretString, StagedEdit, TabularResult,
    classify_query, format_query,
};
use qdx_mcp::{McpServerConfig, McpTransport, server::QdxMcpServer};
use qdx_mongo::schema::{bson_doc_to_json, infer_columns_from_docs};
use qdx_pg::decode::decode_pg_numeric;
use qdx_ui::results_grid::{QueryTableDelegate, prepare_json_documents};
use rmcp::ServiceExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn bench<F: FnMut()>(name: &str, warmup: usize, iters: usize, mut f: F) -> Duration {
    for _ in 0..warmup {
        f();
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        f();
        samples.push(start.elapsed());
    }
    samples.sort_unstable();
    let median = samples[samples.len() / 2];
    let min = samples[0];
    println!(
        "{name:<48} median = {:>9.3} ms  (min = {:>9.3} ms, iters={iters})",
        median.as_secs_f64() * 1_000.0,
        min.as_secs_f64() * 1_000.0
    );
    median
}

fn make_sample_tabular(num_rows: usize) -> QueryResult {
    let columns = vec![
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
        ColumnMeta {
            name: "amount".into(),
            data_type: "numeric".into(),
            nullable: false,
            is_primary_key: false,
        },
        ColumnMeta {
            name: "score".into(),
            data_type: "float8".into(),
            nullable: true,
            is_primary_key: false,
        },
        ColumnMeta {
            name: "active".into(),
            data_type: "bool".into(),
            nullable: false,
            is_primary_key: false,
        },
        ColumnMeta {
            name: "status".into(),
            data_type: "varchar".into(),
            nullable: false,
            is_primary_key: false,
        },
        ColumnMeta {
            name: "created_at".into(),
            data_type: "timestamptz".into(),
            nullable: false,
            is_primary_key: false,
        },
        ColumnMeta {
            name: "user_uuid".into(),
            data_type: "uuid".into(),
            nullable: false,
            is_primary_key: false,
        },
        ColumnMeta {
            name: "notes".into(),
            data_type: "text".into(),
            nullable: true,
            is_primary_key: false,
        },
        ColumnMeta {
            name: "digest".into(),
            data_type: "bytea".into(),
            nullable: false,
            is_primary_key: false,
        },
        ColumnMeta {
            name: "metadata".into(),
            data_type: "jsonb".into(),
            nullable: false,
            is_primary_key: false,
        },
        ColumnMeta {
            name: "region".into(),
            data_type: "text".into(),
            nullable: false,
            is_primary_key: false,
        },
    ];

    let mut rows = Vec::with_capacity(num_rows);
    for i in 0..num_rows {
        let idx = i as i64;
        rows.push(vec![
            DataValue::Int(idx + 1),
            DataValue::String(format!("user{i}@example.com")),
            DataValue::Decimal(format!("{}.{:02}", 100 + (i % 500), i % 100)),
            if i % 7 == 0 {
                DataValue::Null
            } else {
                DataValue::Float((i as f64) * 1.25 + 0.5)
            },
            DataValue::Bool(i % 2 == 0),
            DataValue::String(match i % 3 {
                0 => "paid".into(),
                1 => "pending".into(),
                _ => "shipped".into(),
            }),
            DataValue::Timestamp("2026-12-18T10:15:30+00:00".into()),
            DataValue::Uuid("550e8400-e29b-41d4-a716-446655440000".into()),
            if i % 5 == 0 {
                DataValue::Null
            } else {
                DataValue::String("standard priority order item".into())
            },
            DataValue::Bytes(vec![(i & 0xff) as u8; 32]),
            DataValue::Json(json!({"tier": i % 4, "tags": ["fast", "qdx"]})),
            DataValue::String("us-west-2".into()),
        ]);
    }

    QueryResult {
        statement_index: 0,
        elapsed_ms: 4,
        result: QueryResultKind::Tabular(TabularResult {
            columns,
            rows,
            total_rows: Some(num_rows as u64),
            truncated: false,
        }),
        warnings: Vec::new(),
    }
}

fn make_sql_20kb() -> String {
    let chunk = "WITH recent_orders AS (SELECT o.id, o.user_id, o.total_cents, o.status FROM public.orders o LEFT OUTER JOIN public.users u ON u.id = o.user_id WHERE o.status = 'paid' AND u.region = :region GROUP BY o.id, o.user_id, o.total_cents, o.status HAVING o.total_cents > 100 ORDER BY o.id DESC LIMIT 100 OFFSET 0) SELECT r.id, r.user_id, r.total_cents, 'from where select' AS literal_note FROM recent_orders r INNER JOIN public.accounts a ON a.user_id = r.user_id WHERE a.active = true ORDER BY r.total_cents DESC LIMIT 50; ";
    let mut out = String::with_capacity(21 * 1024);
    while out.len() < 20 * 1024 {
        out.push_str(chunk);
    }
    out
}

fn make_bson_docs(count: usize) -> Vec<Document> {
    let mut docs = Vec::with_capacity(count);
    for i in 0..count {
        docs.push(doc! {
            "_id": ObjectId::new(),
            "user_id": (i as i64) + 1000,
            "email": format!("customer{i}@example.com"),
            "active": i % 2 == 0,
            "balance": (i as f64) * std::f64::consts::PI,
            "tier": match i % 3 { 0 => "free", 1 => "pro", _ => "enterprise" },
            "created_at": mongodb::bson::DateTime::now(),
            "tags": ["alpha", "beta", "gamma"],
            "address": {
                "city": "San Francisco",
                "state": "CA",
                "zip": 94107_i32,
            },
            "login_count": (i % 50) as i32,
            "discount": if i % 4 == 0 { Bson::Null } else { Bson::Double(0.15) },
            "notes": "sample document payload for benchmarking",
            "flags": { "beta": true, "verified": i % 5 != 0 },
            "region": "us-east-1",
            "version": 2_i32,
        });
    }
    docs
}

struct BenchDriver {
    result_200: QueryResult,
}

#[async_trait]
impl DatabaseDriver for BenchDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Postgres
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities::SQL | DriverCapabilities::EXPLAIN | DriverCapabilities::SCHEMA_STRICT
    }

    async fn health_check(&self) -> Result<ConnectionHealth> {
        Ok(ConnectionHealth {
            driver_version: "PostgreSQL 16.4 (bench)".into(),
            latency_ms: 1,
        })
    }

    async fn introspect_schema(&self) -> Result<SchemaTree> {
        Ok(SchemaTree {
            namespaces: vec![NamespaceNode {
                name: "public".into(),
                kind: NamespaceKind::Schema,
                containers: vec![ContainerNode {
                    name: "users".into(),
                    kind: ContainerKind::Table,
                    estimated_rows: Some(200),
                }],
            }],
        })
    }

    async fn describe_object(&self, namespace: &str, name: &str) -> Result<ObjectSchema> {
        Ok(ObjectSchema {
            namespace: namespace.into(),
            name: name.into(),
            kind: ContainerKind::Table,
            fields: vec![FieldInfo {
                name: "id".into(),
                data_type: "int8".into(),
                nullable: false,
                default_value: None,
                is_primary_key: true,
                comment: None,
            }],
            primary_key: vec!["id".into()],
            foreign_keys: Vec::new(),
            indexes: Vec::new(),
            estimated_rows: Some(200),
            sampled_docs: None,
        })
    }

    async fn object_stats(&self, namespace: &str, name: &str) -> Result<ObjectStats> {
        Ok(ObjectStats {
            namespace: namespace.into(),
            name: name.into(),
            estimated_rows: Some(200),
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
        Ok(200)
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
        _query: &str,
        _policy: &ExecutionPolicy,
    ) -> Result<Vec<QueryResult>> {
        Ok(vec![self.result_200.clone()])
    }

    async fn browse_object(
        &self,
        _request: &BrowseRequest,
        _policy: &ExecutionPolicy,
    ) -> Result<QueryResult> {
        Ok(self.result_200.clone())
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
                total_cost: Some(1.0),
                estimated_rows: Some(200),
                actual_time_ms: None,
                actual_rows: None,
                detail: None,
                children: Vec::new(),
            },
            total_cost: Some(1.0),
            execution_time_ms: None,
            raw_json: json!({}),
        })
    }

    async fn apply_staged_edits(
        &self,
        _edits: &[StagedEdit],
        _policy: &ExecutionPolicy,
    ) -> Result<MutationResult> {
        Ok(MutationResult {
            affected_rows: 0,
            summary: "ok".into(),
        })
    }
}

struct BenchFactory {
    result_200: QueryResult,
}

#[async_trait]
impl DriverFactory for BenchFactory {
    fn kind(&self) -> DriverKind {
        DriverKind::Postgres
    }

    async fn connect(
        &self,
        _profile: &ConnectionProfile,
        _secret_uri: &SecretString,
    ) -> Result<Arc<dyn DatabaseDriver>> {
        Ok(Arc::new(BenchDriver {
            result_200: self.result_200.clone(),
        }))
    }
}

fn main() {
    println!("=== qdx performance benchmark ===");

    // B1: SQL Formatter on 20 KB multi-CTE / multi-JOIN script
    let big_sql = make_sql_20kb();
    bench("B1_sql_formatter_20kb", 2, 10, || {
        let formatted = format_query(DriverKind::Postgres, black_box(&big_sql)).unwrap();
        assert!(formatted.contains("SELECT"));
        black_box(formatted);
    });

    // B2: CLI Formatting 10,000 rows x 12 columns
    let tab_10k = make_sample_tabular(10_000);
    let results_10k = [tab_10k.clone()];
    let mut out_buf = Vec::with_capacity(4 * 1024 * 1024);

    bench("B2_cli_format_10k_table", 1, 5, || {
        out_buf.clear();
        write_query_results(&mut out_buf, black_box(&results_10k), OutputFormat::Table).unwrap();
        assert!(out_buf.len() > 100_000);
        black_box(out_buf.len());
    });
    bench("B2_cli_format_10k_json", 1, 5, || {
        out_buf.clear();
        write_query_results(&mut out_buf, black_box(&results_10k), OutputFormat::Json).unwrap();
        assert!(out_buf.len() > 100_000);
        black_box(out_buf.len());
    });
    bench("B2_cli_format_10k_jsonl", 1, 5, || {
        out_buf.clear();
        write_query_results(&mut out_buf, black_box(&results_10k), OutputFormat::Jsonl).unwrap();
        assert!(out_buf.len() > 100_000);
        black_box(out_buf.len());
    });
    bench("B2_cli_format_10k_csv", 1, 5, || {
        out_buf.clear();
        write_query_results(&mut out_buf, black_box(&results_10k), OutputFormat::Csv).unwrap();
        assert!(out_buf.len() > 100_000);
        black_box(out_buf.len());
    });

    let export_dir = TempDir::new().unwrap();
    let csv_path = export_dir.path().join("export.csv");
    bench("B2_cli_export_10k_csv_file", 1, 5, || {
        let file = File::create(&csv_path).unwrap();
        let mut bw = BufWriter::new(file);
        write_query_results(&mut bw, black_box(&results_10k), OutputFormat::Csv).unwrap();
        std::io::Write::flush(&mut bw).unwrap();
        black_box(std::fs::metadata(&csv_path).unwrap().len());
    });

    // B3: PostgreSQL binary NUMERIC decode x 100,000
    let num_samples: [&[u8]; 4] = [
        // 123.45
        &[0, 2, 0, 0, 0, 0, 0, 2, 0, 123, 0x11, 0x94],
        // -0.0050
        &[0, 1, 0xFF, 0xFF, 0x40, 0x00, 0, 4, 0, 50],
        // 987654321098.7654
        &[
            0, 4, 0, 2, 0, 0, 0, 4, 0x26, 0x94, 0x15, 0x3a, 0x04, 0x4a, 0x1d, 0xe6,
        ],
        // 100000000.00
        &[0, 1, 0, 2, 0, 0, 0, 2, 0, 1],
    ];
    bench("B3_pg_numeric_decode_100k", 2, 10, || {
        let mut total_len = 0usize;
        for i in 0..100_000 {
            let s = decode_pg_numeric(black_box(num_samples[i & 3])).unwrap();
            total_len += s.len();
        }
        assert!(total_len > 400_000);
        black_box(total_len);
    });

    // B4: MongoDB BSON -> JSON + Schema Inference (5,000 docs x 15 fields)
    let bson_docs = make_bson_docs(5_000);
    bench("B4_mongo_bson_to_json_and_infer_5k", 1, 5, || {
        let json_docs: Vec<Value> = bson_docs.iter().map(bson_doc_to_json).collect();
        let cols = infer_columns_from_docs(black_box(&json_docs));
        assert!(cols.len() >= 14);
        black_box(cols.len());
    });

    // B5: Local Stores (ProfileStore x 500, HistoryStore x 50, ActivityLogStore x 50)
    let store_dir = TempDir::new().unwrap();
    let secrets = Arc::new(MemorySecretStore::new());
    let profile_store = Arc::new(ProfileStore::with_path_and_secrets(
        store_dir.path().join("connections.toml"),
        secrets,
    ));
    for i in 0..5 {
        profile_store
            .add_profile(AddProfileRequest {
                name: format!("conn-{i}"),
                driver: DriverKind::Postgres,
                uri: SecretString::new("postgres://user:pw@localhost:5432/app"),
                env: EnvironmentTag::Local,
                readonly: Some(false),
                show_all_databases: false,
                tls_mode: None,
                replace: false,
            })
            .unwrap();
    }
    let history_store = HistoryStore::with_dir(store_dir.path());
    let activity_store = ActivityLogStore::with_dir(store_dir.path());

    bench("B5_profile_store_get_500", 2, 10, || {
        let mut count = 0usize;
        for i in 0..500 {
            let p = profile_store
                .get_profile(black_box(&format!("conn-{}", i % 5)))
                .unwrap();
            count += p.name.len();
        }
        assert_eq!(count, 500 * 6);
        black_box(count);
    });
    bench("B5_history_store_record_50", 1, 5, || {
        for i in 0..50 {
            history_store
                .record("conn-0", DriverKind::Postgres, "SELECT 1", i, 3)
                .unwrap();
        }
        assert!(!history_store.list_recent(None, 5).unwrap().is_empty());
    });
    bench("B5_activity_store_record_50", 1, 5, || {
        for _ in 0..50 {
            activity_store
                .record("run_query", Some("conn-0".into()), true, 2, None)
                .unwrap();
        }
        assert!(!activity_store.list_recent(5).unwrap().is_empty());
    });

    // B6: MCP Server Tool Calls (50 calls via real rmcp stdio transport)
    let mcp_dir = TempDir::new().unwrap();
    let mcp_secrets = Arc::new(MemorySecretStore::new());
    let mcp_store = Arc::new(ProfileStore::with_path_and_secrets(
        mcp_dir.path().join("connections.toml"),
        mcp_secrets,
    ));
    mcp_store
        .add_profile(AddProfileRequest {
            name: "bench-pg".into(),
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
    registry.register(Arc::new(BenchFactory {
        result_200: make_sample_tabular(200),
    }));
    let mcp_manager = Arc::new(ConnectionManager::new(
        mcp_store.clone(),
        Arc::new(registry),
    ));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    bench("B6_mcp_50_tool_calls", 1, 5, || {
        rt.block_on(async {
            let server = QdxMcpServer::new(
                mcp_store.clone(),
                mcp_manager.clone(),
                McpServerConfig {
                    connections: vec!["bench-pg".into()],
                    default_max_rows: None,
                    default_timeout_ms: None,
                    auto_generate_token: false,
                    allow_port_fallback: false,
                    tls_sans: Vec::new(),
                    transport: McpTransport::Stdio,
                },
            );
            let (client_io, server_io) = tokio::io::duplex(512 * 1024);
            let (server_read, server_write) = tokio::io::split(server_io);
            let (client_read, mut client_write) = tokio::io::split(client_io);

            let running = server.serve((server_read, server_write)).await.unwrap();
            let mut reader = BufReader::new(client_read);
            let mut line = String::new();

            // Initialize handshake
            client_write
                .write_all(
                    br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"bench","version":"0.1"}}}"#,
                )
                .await
                .unwrap();
            client_write.write_all(b"\n").await.unwrap();
            client_write.flush().await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert!(line.contains("result"));

            client_write
                .write_all(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
                .await
                .unwrap();
            client_write.write_all(b"\n").await.unwrap();
            client_write.flush().await.unwrap();

            // 50 tool calls across list_connections, format_query, run_query (200 rows), export_query_result
            for i in 0..50usize {
                let id = i + 2;
                let req = match i % 5 {
                    0 => json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"list_connections","arguments":{}}}),
                    1 => json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"format_query","arguments":{"driver":"postgres","query":"select id, email from users where id = 1"}}}),
                    2 => json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"run_query","arguments":{"connection":"bench-pg","query":"SELECT * FROM users","max_rows":200}}}),
                    3 => json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"export_query_result","arguments":{"connection":"bench-pg","query":"SELECT * FROM users","format":"csv","max_rows":200}}}),
                    _ => json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"export_query_result","arguments":{"connection":"bench-pg","query":"SELECT * FROM users","format":"markdown","max_rows":200}}}),
                };
                let mut payload = serde_json::to_vec(&req).unwrap();
                payload.push(b'\n');
                client_write.write_all(&payload).await.unwrap();
                client_write.flush().await.unwrap();
                line.clear();
                reader.read_line(&mut line).await.unwrap();
                assert!(line.contains("result"), "unexpected MCP line: {line}");
            }

            drop(client_write);
            drop(reader);
            let _ = running.waiting().await;
        });
    });

    // B7: UI Hot Paths
    bench("B7_ui_status_bar_row_count_1000_frames", 2, 10, || {
        let mut sum = 0usize;
        for _ in 0..1_000 {
            let (rows, trunc) = tab_10k.row_count_and_truncated().unwrap_or((0, false));
            sum += rows + usize::from(trunc);
        }
        assert_eq!(sum, 10_000 * 1_000);
        black_box(sum);
    });

    let mut delegate = QueryTableDelegate::new();
    let tabular_10k = tab_10k.as_tabular().unwrap();
    delegate.set_data(tabular_10k, vec!["id".into()], "");
    bench("B7_ui_table_delegate_filter_10k", 2, 10, || {
        delegate.set_filter(black_box("user99"));
        let row = delegate.row_at(0);
        assert!(row.is_some());
        black_box(row);
    });

    let tab_5k = make_sample_tabular(5_000);
    bench("B7_ui_prepare_json_docs_5k_x20", 1, 5, || {
        let mut total = 0usize;
        for _ in 0..20 {
            let (docs, matched) = prepare_json_documents(Some(black_box(&tab_5k)), "", 100);
            assert_eq!(docs.len(), 100);
            total += matched;
        }
        assert_eq!(total, 5_000 * 20);
        black_box(total);
    });

    let complex_sql = "WITH a AS (SELECT id, email FROM users WHERE active = true), b AS (SELECT user_id, SUM(amount) AS total FROM orders GROUP BY user_id) SELECT a.id, a.email, b.total FROM a JOIN b ON b.user_id = a.id ORDER BY b.total DESC LIMIT 50";
    bench("B7_ui_classify_query_100", 2, 10, || {
        let mut count = 0usize;
        for _ in 0..100 {
            let c = classify_query(
                DriverKind::Postgres,
                black_box(complex_sql),
                EnvironmentTag::Prod,
            );
            count += c.verb.len();
        }
        assert_eq!(count, 600);
        black_box(count);
    });
}
