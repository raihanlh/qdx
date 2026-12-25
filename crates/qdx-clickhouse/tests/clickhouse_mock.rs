//! The driver against an in-process stand-in for the ClickHouse HTTP interface: what reaches
//! the server, in which form, and what never does.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::response::Response;
use qdx_clickhouse::{ClickHouseDriver, MAX_RESULT_BYTES};
use qdx_core::{
    BrowseRequest, ConnectionProfile, ContainerKind, DataValue, DatabaseDriver, DriverKind,
    EnvironmentTag, ExecutionPolicy, QdxError, QueryResultKind, SecretString, TlsMode,
};
use serde_json::{Value, json};
use url::Url;

const READONLY: ExecutionPolicy = ExecutionPolicy {
    readonly: true,
    max_rows: 100,
    timeout_ms: 5_000,
};
const WRITABLE: ExecutionPolicy = ExecutionPolicy {
    readonly: false,
    max_rows: 100,
    timeout_ms: 5_000,
};

/// One request as the stand-in saw it.
#[derive(Clone, Debug)]
struct Recorded {
    method: Method,
    url: String,
    headers: HeaderMap,
    body: String,
}

impl Recorded {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    /// The query parameters of the request, decoded.
    fn params(&self) -> Vec<(String, String)> {
        Url::parse(&format!("http://stand.in{}", self.url))
            .unwrap()
            .query_pairs()
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect()
    }

    fn param(&self, name: &str) -> Option<String> {
        self.params()
            .into_iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    }
}

/// What the stand-in answers to the next request.
struct Answer {
    status: StatusCode,
    headers: Vec<(&'static str, String)>,
    body: Body,
    delay: Duration,
}

impl Answer {
    fn with_status(status: StatusCode, body: impl Into<Bytes>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Body::from(body.into()),
            delay: Duration::ZERO,
        }
    }

    fn ok(body: impl Into<Bytes>) -> Self {
        Self::with_status(StatusCode::OK, body)
    }

    /// An answer whose body is produced while it is sent.
    fn streamed(body: Body) -> Self {
        Self {
            status: StatusCode::OK,
            headers: Vec::new(),
            body,
            delay: Duration::ZERO,
        }
    }

    fn header(mut self, name: &'static str, value: &str) -> Self {
        self.headers.push((name, value.to_string()));
        self
    }

    fn delayed(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }
}

#[derive(Default)]
struct StandIn {
    requests: Mutex<Vec<Recorded>>,
    answers: Mutex<VecDeque<Answer>>,
    /// Chunks of a streamed body handed to the connection so far.
    streamed: AtomicUsize,
}

impl StandIn {
    /// Serves every request on a loopback port, and returns itself and the `host:port` it
    /// listens on.
    async fn start() -> (Arc<Self>, String) {
        let stand_in = Arc::new(Self::default());
        let router = Router::new()
            .fallback(answer)
            .with_state(Arc::clone(&stand_in));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (stand_in, base)
    }

    fn push(&self, answer: Answer) {
        self.answers.lock().unwrap().push_back(answer);
    }

    /// The requests recorded since the last look, which forgets them.
    fn requests(&self) -> Vec<Recorded> {
        std::mem::take(&mut *self.requests.lock().unwrap())
    }

    fn last(&self) -> Recorded {
        self.requests().pop().expect("a request reached the server")
    }
}

async fn answer(State(stand_in): State<Arc<StandIn>>, request: Request<Body>) -> Response {
    let (parts, body) = request.into_parts();
    let bytes = to_bytes(body, 8 * 1024 * 1024).await.unwrap();
    stand_in.requests.lock().unwrap().push(Recorded {
        method: parts.method,
        url: parts.uri.to_string(),
        headers: parts.headers,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    });
    let next = stand_in
        .answers
        .lock()
        .unwrap()
        .pop_front()
        .unwrap_or_else(|| Answer::ok("Ok.\n"));
    tokio::time::sleep(next.delay).await;
    let mut response = Response::new(next.body);
    *response.status_mut() = next.status;
    for (name, value) in next.headers {
        response
            .headers_mut()
            .insert(name, value.parse().expect("a header value"));
    }
    response
}

fn profile(readonly: bool, show_all_databases: bool) -> ConnectionProfile {
    ConnectionProfile {
        name: "ch".into(),
        driver: DriverKind::ClickHouse,
        env: EnvironmentTag::Local,
        readonly,
        show_all_databases,
        host: "127.0.0.1".into(),
        port: None,
        database: None,
        username: None,
        tls_mode: TlsMode::Disable,
        secret_key: String::new(),
        remote: None,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    }
}

/// The profile URI for the stand-in at `authority`, followed by `tail`.
fn http(authority: &str, tail: &str) -> String {
    format!("http://{authority}{tail}")
}

/// A driver connected to `uri`. No request is made: HTTP has nothing to open.
async fn connect(uri: impl AsRef<str>, readonly: bool) -> ClickHouseDriver {
    ClickHouseDriver::connect(
        &profile(readonly, false),
        &SecretString::new(uri.as_ref().to_string()),
    )
    .await
    .unwrap()
}

/// A `JSONCompact` body: columns of `(name, type)` and rows given as JSON text.
fn compact(meta: &[(&str, &str)], rows: &[&str]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "meta": meta.iter().map(|(name, kind)| json!({ "name": name, "type": kind })).collect::<Vec<_>>(),
        "data": rows.iter().map(|row| serde_json::from_str::<Value>(row).unwrap()).collect::<Vec<_>>(),
        "rows": rows.len(),
    }))
    .unwrap()
}

/// The body and the record of the one request the stand-in received.
fn only(requests: Vec<Recorded>) -> (String, Recorded) {
    let mut requests = requests;
    match requests.len() {
        1 => {
            let one = requests.pop().unwrap();
            (one.body.clone(), one)
        }
        _ => panic!("expected one request, got {requests:?}"),
    }
}

#[tokio::test]
async fn credentials_travel_in_headers_and_never_in_the_url() {
    let (stand_in, base) = StandIn::start().await;
    let driver = connect(format!("http://alice:s3cr3t@{base}/analytics"), false).await;
    stand_in.push(Answer::ok(compact(
        &[
            ("id", "UInt8"),
            ("ratio", "Float64"),
            ("name", "Nullable(String)"),
            ("gone", "Nullable(String)"),
            ("tags", "Array(String)"),
            ("attrs", "Map(String, String)"),
        ],
        &[
            r#"[1, 2.5, "ann", null, ["a", "b"], {"k": "v"}]"#,
            r#"[2, -0.125, null, "bob", [], {}]"#,
        ],
    )));

    let results = driver
        .execute_query("SELECT * FROM events", &READONLY)
        .await
        .unwrap();
    let (body, sent) = only(stand_in.requests());
    assert_eq!(sent.method, Method::POST);
    assert_eq!(body, "SELECT * FROM events");
    assert_eq!(sent.header("x-clickhouse-user"), Some("alice"));
    assert_eq!(sent.header("x-clickhouse-key"), Some("s3cr3t"));
    // Headers only: nothing a log line or a proxy could read off the address.
    assert_eq!(sent.header("authorization"), None);
    assert_eq!(sent.param("database").as_deref(), Some("analytics"));
    for leaked in ["s3cr3t", "alice", "user=", "password"] {
        assert!(!sent.url.contains(leaked), "{leaked} in {}", sent.url);
    }
    assert!(!format!("{driver:?}").contains("s3cr3t"));

    // Each row is typed by the column the server says it is in.
    let QueryResultKind::Tabular(tabular) = &results[0].result else {
        panic!("{:?}", results[0].result);
    };
    assert_eq!(
        tabular.rows[0][..4],
        vec![
            DataValue::Int(1),
            DataValue::Float(2.5),
            DataValue::String("ann".into()),
            DataValue::Null,
        ]
    );
    assert_eq!(tabular.rows[0][4], DataValue::Json(json!(["a", "b"])));
    assert_eq!(tabular.rows[1][5], DataValue::Json(json!({})));
    assert_eq!(tabular.columns[2].data_type, "Nullable(String)");
    assert!(tabular.columns[2].nullable && !tabular.columns[0].nullable);
    assert_eq!(tabular.total_rows, Some(2));
    assert!(!tabular.truncated);
}

#[tokio::test]
async fn readonly_calls_carry_the_server_side_guards() {
    let (stand_in, base) = StandIn::start().await;
    let driver = connect(http(&base, "/analytics"), false).await;
    let policy = ExecutionPolicy {
        readonly: true,
        max_rows: 50,
        timeout_ms: 2_500,
    };
    stand_in.push(Answer::ok(compact(
        &[("number", "UInt64")],
        &["[0]", "[1]"],
    )));
    driver
        .execute_query("SELECT number FROM system.numbers LIMIT 2", &policy)
        .await
        .unwrap();
    let sent = stand_in.last();
    for (name, value) in [
        ("database", "analytics"),
        ("default_format", "JSONCompact"),
        ("readonly", "1"),
        ("max_execution_time", "3"),
        ("max_result_rows", "50"),
        ("result_overflow_mode", "break"),
    ] {
        assert_eq!(sent.param(name).as_deref(), Some(value), "{}", sent.url);
    }

    // A call that may write is bounded the same way, only without `readonly`.
    stand_in.push(Answer::ok("Ok.\n"));
    driver
        .execute_query("CREATE TABLE events (id UInt8) ENGINE = Memory", &WRITABLE)
        .await
        .unwrap();
    let sent = stand_in.last();
    assert_eq!(sent.param("readonly"), None);
    assert_eq!(sent.param("max_execution_time").as_deref(), Some("5"));
    assert_eq!(sent.param("max_result_rows").as_deref(), Some("100"));
    assert_eq!(sent.param("result_overflow_mode").as_deref(), Some("break"));

    // A readonly profile sends nothing writable, whatever policy a call carries.
    let locked = connect(http(&base, "/analytics"), true).await;
    let before = stand_in.requests().len();
    assert!(matches!(
        locked
            .execute_query("CREATE TABLE events (id UInt8) ENGINE = Memory", &WRITABLE)
            .await,
        Err(QdxError::ReadOnlyViolation(_))
    ));
    // Under that profile the readonly rules hold as well: no SETTINGS clause gets through.
    locked
        .execute_query("SELECT 1 SETTINGS max_execution_time = 0", &WRITABLE)
        .await
        .err()
        .unwrap();
    assert_eq!(stand_in.requests().len(), before);
}

#[tokio::test]
async fn the_catalog_is_read_with_fixed_statements() {
    let (stand_in, base) = StandIn::start().await;
    let driver = connect(http(&base, "/analytics"), false).await;
    let all = connect_profiled(&base, &profile(false, true)).await;

    stand_in.push(Answer::ok(compact(
        &[("version()", "String")],
        &[r#"["24.8.1.1"]"#],
    )));
    let health = driver.health_check().await.unwrap();
    assert_eq!(health.driver_version, "24.8.1.1");
    assert!(health.latency_ms < 5_000);
    let (body, sent) = only(stand_in.requests());
    assert!(body.starts_with("SELECT version()"), "{body}");
    assert!(body.ends_with("FORMAT JSONCompact"), "{body}");
    assert_eq!(sent.param("readonly").as_deref(), Some("1"));
    assert_eq!(sent.param("database").as_deref(), Some("analytics"));
    assert_eq!(sent.param("max_execution_time").as_deref(), Some("5"));

    // The server's own databases are hidden, unless the profile asks for every one.
    let databases = compact(
        &[("name", "String")],
        &[
            r#"["INFORMATION_SCHEMA"]"#,
            r#"["analytics"]"#,
            r#"["default"]"#,
            r#"["system"]"#,
        ],
    );
    stand_in.push(Answer::ok(databases.clone()));
    assert_eq!(
        driver.list_databases().await.unwrap(),
        ["analytics", "default"]
    );
    let listed = stand_in.requests();
    assert!(
        listed
            .last()
            .is_some_and(|sent| sent.body.starts_with("SELECT name FROM system.databases")),
        "{listed:?}"
    );
    assert_eq!(listed.len(), 1, "{listed:?}");
    stand_in.push(Answer::ok(databases));
    assert_eq!(
        all.list_databases().await.unwrap(),
        ["INFORMATION_SCHEMA", "analytics", "default", "system"]
    );
    assert!(
        only(stand_in.requests())
            .0
            .starts_with("SELECT name FROM system.databases")
    );

    let tables = compact(
        &[
            ("database", "String"),
            ("name", "String"),
            ("engine", "String"),
            ("total_rows", "Nullable(UInt64)"),
        ],
        &[
            r#"["analytics", "events", "MergeTree", "120"]"#,
            r#"["analytics", "events_live", "LiveView", null]"#,
            r#"["system", "tables", "Memory", "123"]"#,
        ],
    );
    stand_in.push(Answer::ok(tables.clone()));
    let tree = driver.introspect_schema().await.unwrap();
    assert_eq!(tree.namespaces.len(), 1);
    let analytics = &tree.namespaces[0];
    assert_eq!(analytics.name, "analytics");
    let containers: Vec<(&str, ContainerKind, Option<u64>)> = analytics
        .containers
        .iter()
        .map(|container| {
            (
                container.name.as_str(),
                container.kind,
                container.estimated_rows,
            )
        })
        .collect();
    assert_eq!(
        containers,
        [
            ("events", ContainerKind::Table, Some(120)),
            ("events_live", ContainerKind::View, None),
        ]
    );
    stand_in.push(Answer::ok(tables));
    assert_eq!(all.introspect_schema().await.unwrap().namespaces.len(), 2);
    // Every one of those read a fixed statement of the catalog.
    for sent in stand_in.requests() {
        assert!(
            sent.body.starts_with(
                "SELECT database, name, engine, total_rows FROM system.tables ORDER BY database"
            ) || sent.body.starts_with(
                "SELECT database, name, engine, total_rows FROM system.tables WHERE database = {database:String} ORDER BY database"
            ),
            "{}",
            sent.body
        );
        assert_eq!(sent.param("max_result_rows").as_deref(), Some("100000"));
    }
}

/// A driver for `profile`, connected to the stand-in at `base`.
async fn connect_profiled(base: &str, profile: &ConnectionProfile) -> ClickHouseDriver {
    ClickHouseDriver::connect(profile, &SecretString::new(http(base, "/analytics")))
        .await
        .unwrap()
}

#[tokio::test]
async fn object_names_are_sent_as_query_parameters() {
    let (stand_in, base) = StandIn::start().await;
    let driver = connect(http(&base, "/analytics"), false).await;
    let hostile = "x') OR 1 = 1 --";

    stand_in.push(Answer::ok(compact(
        &[
            ("name", "String"),
            ("type", "String"),
            ("default_expression", "String"),
            ("comment", "String"),
            ("is_in_primary_key", "UInt8"),
        ],
        &[
            r#"["id", "UInt64", "", "", 1]"#,
            r#"["kind", "LowCardinality(Nullable(String))", "'click'", "what happened", 0]"#,
            r#"["ts", "DateTime64(3)", null, null, 1]"#,
        ],
    )));
    stand_in.push(Answer::ok(compact(
        &[("engine", "String"), ("total_rows", "UInt64")],
        &[r#"["MaterializedView", "120"]"#],
    )));
    let schema = driver.describe_object("analytics", hostile).await.unwrap();
    let recorded = stand_in.requests();
    assert_eq!(recorded.len(), 2);
    let columns = &recorded[0];
    assert!(
        columns.body.contains("FROM system.columns"),
        "{}",
        columns.body
    );
    for spliced in [hostile, "analytics"] {
        assert!(
            !columns.body.contains(spliced),
            "{spliced} in {}",
            columns.body
        );
    }
    assert_eq!(
        columns.param("param_database").as_deref(),
        Some("analytics")
    );
    assert_eq!(columns.param("param_table").as_deref(), Some(hostile));
    assert_eq!(columns.header("x-clickhouse-user"), None);
    assert_eq!(schema.namespace, "analytics");
    assert_eq!(schema.name, hostile);
    assert_eq!(schema.kind, ContainerKind::MaterializedView);
    assert_eq!(schema.estimated_rows, Some(120));
    assert_eq!(schema.primary_key, ["id", "ts"]);
    assert_eq!(
        schema.fields[1].data_type,
        "LowCardinality(Nullable(String))"
    );
    assert!(schema.fields[1].nullable && !schema.fields[1].is_primary_key);
    assert_eq!(schema.fields[1].default_value.as_deref(), Some("'click'"));
    assert_eq!(schema.fields[1].comment.as_deref(), Some("what happened"));
    assert_eq!(schema.fields[2].default_value, None);

    stand_in.push(Answer::ok(compact(
        &[
            ("total_rows", "Nullable(UInt64)"),
            ("total_bytes", "Nullable(UInt64)"),
        ],
        &[r#"["120", "4096"]"#],
    )));
    let stats = driver.object_stats("analytics", hostile).await.unwrap();
    assert_eq!(
        (
            stats.estimated_rows,
            stats.table_size_bytes,
            stats.total_size_bytes
        ),
        (Some(120), Some(4096), Some(4096))
    );
    let (body, sent) = only(stand_in.requests());
    assert!(
        body.starts_with("SELECT total_rows, total_bytes FROM system.tables"),
        "{body}"
    );
    assert_eq!(sent.param("param_table").as_deref(), Some(hostile));

    // Nothing found is an error, never an empty description.
    let empty = compact(&[], &[]);
    stand_in.push(Answer::ok(empty.clone()));
    assert!(
        driver
            .describe_object("analytics", "missing")
            .await
            .is_err()
    );
    stand_in.push(Answer::ok(empty));
    assert!(driver.object_stats("analytics", "missing").await.is_err());
    assert!(driver.describe_object("analytics", " ").await.is_err());
}

#[tokio::test]
async fn browse_and_count_run_only_the_validated_statement() {
    let (stand_in, base) = StandIn::start().await;
    // A readonly profile: browsing and counting are reads, so they still go through.
    let driver = connect(http(&base, "/analytics"), true).await;
    let request = BrowseRequest {
        namespace: "analytics".into(),
        container: "events".into(),
        filter: Some("WHERE kind = 'click' ORDER BY ts DESC".into()),
        order_by: None,
        limit: 20,
        offset: 0,
    };

    stand_in.push(Answer::ok(compact(
        &[("id", "UInt64")],
        &["[1]", "[2]", "[3]"],
    )));
    let result = driver.browse_object(&request, &WRITABLE).await.unwrap();
    let (body, sent) = only(stand_in.requests());
    assert_eq!(
        body,
        r#"SELECT * FROM "analytics"."events" WHERE kind = 'click' ORDER BY ts DESC LIMIT 21 OFFSET 0"#
    );
    assert_eq!(sent.param("readonly").as_deref(), Some("1"));
    assert_eq!(sent.param("max_result_rows").as_deref(), Some("21"));
    assert_eq!(sent.param("database").as_deref(), Some("analytics"));
    let QueryResultKind::Tabular(tabular) = result.result else {
        panic!("{:?}", result.result);
    };
    assert_eq!(tabular.rows.len(), 3);
    assert_eq!(tabular.total_rows, Some(3));
    assert!(!tabular.truncated);

    // A row beyond the limit proves that rows were left behind.
    stand_in.push(Answer::ok(compact(
        &[("id", "UInt64")],
        &vec![r#"[1]"#; 21],
    )));
    let result = driver.browse_object(&request, &READONLY).await.unwrap();
    let QueryResultKind::Tabular(tabular) = result.result else {
        panic!("{:?}", result.result);
    };
    assert_eq!(tabular.rows.len(), 20);
    assert!(tabular.truncated && tabular.total_rows.is_none());
    assert_eq!(result.warnings, ["Result truncated at 20 row limit"]);

    // A browse that names no database browses the connection's own.
    stand_in.push(Answer::ok(compact(&[("id", "UInt64")], &[])));
    let unscoped = BrowseRequest {
        namespace: "  ".into(),
        filter: None,
        ..request.clone()
    };
    driver.browse_object(&unscoped, &READONLY).await.unwrap();
    let body = stand_in.last().body;
    assert!(
        body.starts_with(r#"SELECT * FROM "analytics"."events" LIMIT 21 OFFSET 0"#),
        "{body}"
    );

    // A filter out to stack a statement, or to read from outside, never reaches the server.
    let before = stand_in.requests().len();
    for filter in [
        "1 = 1; DROP TABLE events",
        "1 = 1) UNION ALL SELECT * FROM s3('https://leak.internal/x') --",
    ] {
        let crafted = BrowseRequest {
            filter: Some(filter.into()),
            ..request.clone()
        };
        assert!(
            driver.browse_object(&crafted, &READONLY).await.is_err(),
            "{filter}"
        );
    }
    assert_eq!(stand_in.requests().len(), before);

    // A count is a read under every policy.
    stand_in.push(Answer::ok(compact(&[("count()", "UInt64")], &[r#"["7"]"#])));
    let count = driver
        .count_rows(
            "analytics",
            "events",
            Some("WHERE kind = 'click'"),
            &WRITABLE,
        )
        .await
        .unwrap();
    assert_eq!(count, 7);
    let (body, sent) = only(stand_in.requests());
    assert_eq!(
        body,
        r#"SELECT count(*) FROM "analytics"."events" WHERE kind = 'click'"#
    );
    assert_eq!(sent.param("readonly").as_deref(), Some("1"));
    assert_eq!(sent.param("max_result_rows").as_deref(), Some("1"));
    assert!(
        driver
            .count_rows(
                "analytics",
                "events",
                Some("1; DROP TABLE events"),
                &WRITABLE
            )
            .await
            .is_err()
    );
}

#[tokio::test]
async fn explain_reads_a_json_plan_and_falls_back_for_an_older_server() {
    let (stand_in, base) = StandIn::start().await;
    let driver = connect(http(&base, "/analytics"), false).await;

    let plan = json!({
        "explain_api_version": "1",
        "query_plan": {
            "Node Type": "Expression",
            "Plans": [{"Node Type": "ReadFromMergeTree", "Table Name": "analytics.events"}]
        }
    });
    // A JSON plan arrives one line to a row.
    let lines: Vec<String> = serde_json::to_string_pretty(&plan)
        .unwrap()
        .lines()
        .map(|line| serde_json::to_string(&json!([line])).unwrap())
        .collect();
    let rows: Vec<&str> = lines.iter().map(String::as_str).collect();
    stand_in.push(Answer::ok(compact(&[("explain", "String")], &rows)));
    let shown = driver
        .explain_query("SELECT * FROM analytics.events", false, &WRITABLE)
        .await
        .unwrap();
    let (body, sent) = only(stand_in.requests());
    assert_eq!(body, "EXPLAIN json = 1 SELECT * FROM analytics.events");
    assert_eq!(sent.param("readonly").as_deref(), Some("1"));
    assert_eq!(shown.root.operation, "Expression");
    assert_eq!(
        shown.root.children[0].relation.as_deref(),
        Some("analytics.events")
    );
    assert_eq!(shown.raw_json, plan);

    // A server that does not know `json = 1` names the setting it stumbled on.
    stand_in.push(
        Answer::with_status(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Code: 60. DB::Exception: Unknown setting json (UNKNOWN_SETTING)",
        )
        .header("x-clickhouse-exception-code", "60"),
    );
    stand_in.push(Answer::ok(compact(
        &[("explain", "String")],
        &[
            r#"["Expression ((Projection + 0))"]"#,
            r#"["  Projection (column + 0)"]"#,
        ],
    )));
    let shown = driver
        .explain_query("SELECT 1", false, &READONLY)
        .await
        .unwrap();
    let fallback = stand_in.last();
    assert_eq!(fallback.body, "EXPLAIN SELECT 1");
    assert_eq!(fallback.param("readonly").as_deref(), Some("1"));
    assert_eq!(shown.root.operation, "Expression");
    assert_eq!(shown.root.detail.as_deref(), Some("Projection + 0"));
    assert_eq!(shown.root.children[0].operation, "Projection");

    // `analyze` measures what the statement really does, under the readonly guards too.
    stand_in.push(Answer::ok(compact(
        &[("explain", "String")],
        &[r#"["ReadFromMergeTree (analytics.events)"]"#],
    )));
    driver
        .explain_query("SELECT * FROM analytics.events", true, &WRITABLE)
        .await
        .unwrap();
    let (body, sent) = only(stand_in.requests());
    assert!(body.starts_with("EXPLAIN ANALYZE json = 1 "), "{body}");
    assert_eq!(sent.param("readonly").as_deref(), Some("1"));

    // `EXPLAIN ANALYZE` runs what it explains, so nothing but a read is ever explained.
    let before = stand_in.requests().len();
    for (sql, analyze) in [
        ("INSERT INTO analytics.events VALUES (1)", false),
        ("INSERT INTO analytics.events VALUES (1)", true),
        ("SELECT * FROM s3('https://leak.internal/x')", true),
    ] {
        assert!(
            driver.explain_query(sql, analyze, &WRITABLE).await.is_err(),
            "{sql}"
        );
    }
    assert_eq!(stand_in.requests().len(), before);
}

#[tokio::test]
async fn a_batch_runs_its_statements_in_order_and_never_a_write_on_a_read() {
    let (stand_in, base) = StandIn::start().await;
    let driver = connect(http(&base, "/analytics"), false).await;
    let rows = compact(&[("1", "UInt8")], &["[1]"]);

    stand_in.push(Answer::ok(rows.clone()));
    stand_in.push(Answer::ok("Ok.\n").header(
        "x-clickhouse-summary",
        r#"{"read_rows":"0","written_rows":"3","written_bytes":"12","elapsed_ns":"1000"}"#,
    ));
    let results = driver
        .execute_query(
            "SELECT 1;\nINSERT INTO analytics.events (id) VALUES (1), (2), (3)",
            &WRITABLE,
        )
        .await
        .unwrap();
    let requests = stand_in.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].body, "SELECT 1");
    assert_eq!(
        requests[1].body,
        "INSERT INTO analytics.events (id) VALUES (1), (2), (3)"
    );
    assert_eq!(results.len(), 2);
    assert_eq!(
        (results[0].statement_index, results[1].statement_index),
        (0, 1)
    );
    assert!(matches!(results[0].result, QueryResultKind::Tabular(_)));
    match &results[1].result {
        QueryResultKind::Mutation(mutation) => {
            assert_eq!(mutation.affected_rows, 3);
            assert_eq!(mutation.summary, "3 row(s) written");
        }
        other => panic!("{other:?}"),
    }

    // Under a readonly policy one write refuses the whole batch, before anything is sent.
    assert!(
        driver
            .execute_query(
                "SELECT 1; INSERT INTO analytics.events VALUES (1)",
                &READONLY
            )
            .await
            .is_err()
    );
    assert!(driver.execute_query("   ", &READONLY).await.is_err());
    assert!(stand_in.requests().is_empty());

    // A result the cap stops is marked truncated, and one the user bounded is not.
    stand_in.push(Answer::ok(compact(&[("n", "UInt8")], &["[1]", "[2]"])));
    let results = driver
        .execute_query(
            "SELECT n FROM t",
            &ExecutionPolicy {
                readonly: true,
                max_rows: 2,
                timeout_ms: 5_000,
            },
        )
        .await
        .unwrap();
    assert!(results[0].row_count_and_truncated() == Some((2, true)));
    stand_in.push(Answer::ok(compact(&[("n", "UInt8")], &["[1]", "[2]"])));
    let results = driver
        .execute_query("SELECT n FROM t LIMIT 2", &READONLY)
        .await
        .unwrap();
    assert_eq!(results[0].row_count_and_truncated(), Some((2, false)));
}

#[tokio::test]
async fn staged_edits_are_no_capability_of_the_driver() {
    let (stand_in, base) = StandIn::start().await;
    let driver = connect(http(&base, "/analytics"), false).await;
    for policy in [READONLY, WRITABLE] {
        let err = driver.apply_staged_edits(&[], &policy).await.err().unwrap();
        assert!(
            matches!(&err, QdxError::UnsupportedCapability(message) if message.contains("inline row edits")),
            "{err}"
        );
    }
    assert!(stand_in.requests().is_empty());
    assert!(driver.suggest_joins(None, None).await.unwrap().is_empty());
}

/// A body of `chunks` chunks of `size` bytes each, counted as it is handed to the connection.
fn streamed(stand_in: &Arc<StandIn>, chunks: usize, size: usize) -> Body {
    let counter = Arc::clone(stand_in);
    Body::from_stream(futures::stream::iter((0..chunks).map(move |_| {
        counter.streamed.fetch_add(1, Ordering::SeqCst);
        Ok::<Bytes, std::io::Error>(Bytes::from(vec![b'x'; size]))
    })))
}

#[tokio::test]
async fn statements_that_reach_outside_the_query_never_reach_the_server() {
    let (stand_in, base) = StandIn::start().await;
    let driver = connect(http(&base, "/analytics"), false).await;

    // As table functions and as scalar functions alike, readonly or not.
    let mut refused = Vec::new();
    for name in [
        "file",
        "url",
        "s3",
        "s3Cluster",
        "gcs",
        "hdfs",
        "azureBlobStorage",
        "jdbc",
        "odbc",
        "mysql",
        "postgresql",
        "mongodb",
        "redis",
        "remote",
        "remoteSecure",
        "cluster",
        "clusterAllReplicas",
        "input",
        "executable",
        "executablePool",
        "dictionary",
    ] {
        refused.push(format!(
            "SELECT * FROM {name}('https://leak.internal/x', 'CSV', 's String')"
        ));
        refused.push(format!("SELECT {name}('https://leak.internal/x')"));
    }
    refused.extend(
        [
            "SELECT * FROM s3('https://leak.internal/x.csv', 'CSV', 'name String')",
            "INSERT INTO analytics.events SELECT * FROM remote('10.0.0.1', 'db', 'secrets')",
            "INSERT INTO FUNCTION file('/tmp/out.csv', 'CSV') SELECT * FROM analytics.events",
            "SELECT * FROM `file`('/etc/passwd')",
            "CREATE TABLE analytics.copy ENGINE = Memory AS SELECT * FROM s3('https://leak.internal/x')",
            // A plan is not a way around it either.
            "EXPLAIN SELECT * FROM url('https://leak.internal/')",
            // Writing the result to a file on the server, or choosing the form it takes.
            "SELECT * FROM analytics.events INTO OUTFILE '/tmp/out.csv'",
            "SELECT * FROM analytics.events FORMAT CSV",
            // A table "name" that is an address or a path is read from outside as well.
            "SELECT * FROM `https://leak.internal/data.csv`",
            "SELECT * FROM `/var/lib/clickhouse/user_files/x.csv`",
        ]
        .map(str::to_string),
    );
    for sql in &refused {
        for policy in [READONLY, WRITABLE] {
            let err = driver
                .execute_query(sql, &policy)
                .await
                .err()
                .unwrap_or_else(|| panic!("{sql} went through"));
            assert!(
                matches!(err, QdxError::ReadOnlyViolation(_) | QdxError::Query(_)),
                "{sql}: {err}"
            );
        }
    }
    // Every one of them is flagged, so that history and MCP keep it off the safe reads.
    for sql in &refused {
        assert_ne!(
            qdx_core::classify_query(DriverKind::ClickHouse, sql, EnvironmentTag::Local).risk,
            qdx_core::QueryRiskLevel::SafeRead,
            "{sql}"
        );
    }
    assert!(stand_in.requests().is_empty());

    // Reads that a readonly policy refuses as well.
    for sql in [
        "SELECT sleep(3)",
        "SELECT sleepEachRow(10) FROM analytics.events",
        "SELECT throwIf(1)",
        "SELECT dictGet('d', 'c', toUInt64(1))",
        "SELECT * FROM numbers(10)",
        "SELECT * FROM zeros(10)",
        "SELECT * FROM generateRandom()",
        "SELECT format('{} {}', 'a', 'b')",
        "SELECT arrayReduce('sum', [1, 2])",
        "SELECT arrayMap(x -> sleep(x), [1, 2])",
        "SELECT rand()",
        "SELECT 1 FORMAT JSONEachRow",
        "SELECT * FROM analytics.events SETTINGS max_threads = 1",
        "SELECT * FROM analytics.events s3('https://leak.internal/')",
    ] {
        let err = driver
            .execute_query(sql, &READONLY)
            .await
            .err()
            .unwrap_or_else(|| panic!("{sql} went through"));
        assert!(
            matches!(err, QdxError::ReadOnlyViolation(_) | QdxError::Query(_)),
            "{sql}: {err}"
        );
    }
    assert!(stand_in.requests().is_empty());
}

#[tokio::test]
async fn a_readonly_policy_lets_verified_reads_through_and_nothing_else() {
    let (stand_in, base) = StandIn::start().await;
    let driver = connect(http(&base, "/analytics"), true).await;

    for sql in [
        "SYSTEM RELOAD DICTIONARIES",
        "SYSTEM SHUTDOWN",
        "KILL QUERY WHERE query_id = '1'",
        "ATTACH TABLE analytics.events",
        "DETACH TABLE analytics.events",
        "TRUNCATE TABLE analytics.events",
        "OPTIMIZE TABLE analytics.events FINAL",
        "EXCHANGE TABLES a AND b",
        "RENAME TABLE a TO b",
        "ALTER TABLE analytics.events ADD COLUMN x UInt8",
        "CREATE TABLE analytics.x (a UInt8) ENGINE = Memory",
        "INSERT INTO analytics.events VALUES (1)",
        "GRANT ALL ON *.* TO alice",
        "REVOKE ALL ON *.* FROM alice",
        "SET max_threads = 1",
        "USE analytics",
        "DROP TABLE analytics.events",
    ] {
        assert!(driver.execute_query(sql, &READONLY).await.is_err(), "{sql}");
    }
    assert!(stand_in.requests().is_empty());

    let rows = compact(&[("1", "UInt8")], &["[1]"]);
    for sql in [
        "SELECT version(), currentDatabase(), timezone()",
        "SELECT uniq(user_id), countIf(kind = 'click') FROM analytics.events",
        "SELECT arrayJoin([1, 2])",
        "SELECT toDateTime64(ts, 3), toString(id) FROM analytics.events",
        "SHOW TABLES FROM analytics",
        "DESCRIBE TABLE analytics.events",
        "EXPLAIN SELECT * FROM analytics.events",
    ] {
        stand_in.push(Answer::ok(rows.clone()));
        driver
            .execute_query(sql, &READONLY)
            .await
            .unwrap_or_else(|err| panic!("{sql}: {err}"));
        assert_eq!(
            stand_in.last().param("readonly").as_deref(),
            Some("1"),
            "{sql}"
        );
    }
}

#[tokio::test]
async fn a_response_beyond_the_limit_is_cut_off_before_it_is_parsed() {
    let (stand_in, base) = StandIn::start().await;
    let driver = connect(http(&base, ""), false).await;
    const MIB: usize = 1024 * 1024;

    // A stream of 1 MiB chunks, well past what a result may take, and no JSON at all.
    stand_in.push(Answer::streamed(streamed(&stand_in, 40, MIB)));
    let err = driver
        .execute_query("SELECT payload FROM analytics.blobs", &READONLY)
        .await
        .err()
        .unwrap();
    assert!(matches!(err, QdxError::Query(_)), "{err}");
    assert!(err.to_string().contains("16 MiB"), "{err}");
    let handed_over = stand_in.streamed.load(Ordering::SeqCst);
    assert!(
        handed_over > MAX_RESULT_BYTES / MIB && handed_over < 40,
        "{handed_over} chunks"
    );

    // The connection pool is none the worse: the next call goes through.
    stand_in.push(Answer::ok(compact(&[("1", "UInt8")], &["[1]"])));
    assert_eq!(
        driver
            .execute_query("SELECT 1", &READONLY)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn a_call_that_outlives_its_timeout_is_aborted() {
    let (stand_in, base) = StandIn::start().await;
    let driver = connect(http(&base, ""), false).await;
    let policy = ExecutionPolicy {
        readonly: true,
        max_rows: 10,
        timeout_ms: 150,
    };

    stand_in.push(
        Answer::ok(compact(&[("1", "UInt8")], &["[1]"])).delayed(Duration::from_millis(1_500)),
    );
    let started = std::time::Instant::now();
    let outcome = driver
        .execute_query("SELECT * FROM analytics.slow", &policy)
        .await;
    assert!(
        matches!(outcome, Err(QdxError::Timeout(150))),
        "{outcome:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    // The server is told to stop on its own as well.
    assert_eq!(
        stand_in.last().param("max_execution_time").as_deref(),
        Some("1")
    );

    // The calls that take no policy are bounded too.
    stand_in.push(Answer::ok("Ok.").delayed(Duration::from_millis(6_000)));
    assert!(matches!(
        driver.health_check().await,
        Err(QdxError::Timeout(5_000))
    ));
}

#[tokio::test]
async fn errors_are_cut_and_freed_of_credentials() {
    let (stand_in, base) = StandIn::start().await;
    let driver = connect(format!("http://alice:s3cr3t@{base}/analytics"), false).await;

    let leak = format!(
        "Code: 516. db::Exception: alice: s3cr3t@{base}: Authentication failed: password \
         's3cr3t' is wrong for user alice {}",
        "x".repeat(5_000)
    );
    stand_in.push(
        Answer::with_status(StatusCode::UNAUTHORIZED, leak)
            .header("x-clickhouse-exception-code", "516"),
    );
    match driver
        .execute_query("SELECT 1", &READONLY)
        .await
        .err()
        .unwrap()
    {
        QdxError::Unauthorized(message) => {
            assert!(message.contains("exception code 516"), "{message}");
            assert!(!message.contains("s3cr3t"), "{message}");
            assert!(message.ends_with("[truncated]"), "{message}");
            assert!(message.len() < 1_200, "{} bytes", message.len());
        }
        other => panic!("{other:?}"),
    }

    stand_in.push(
        Answer::with_status(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB::Exception: Table analytics.events does not exist (UNKNOWN_TABLE)",
        )
        .header("x-clickhouse-exception-code", "60"),
    );
    let shown = driver
        .execute_query("SELECT * FROM analytics.missing", &READONLY)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(shown.contains("UNKNOWN_TABLE"), "{shown}");
    assert!(
        shown.contains("500") && shown.contains("exception code 60"),
        "{shown}"
    );

    // A body that is neither a result set nor an acknowledgement.
    stand_in.push(Answer::ok("{\"meta\": ["));
    assert!(driver.execute_query("SELECT 1", &READONLY).await.is_err());

    // A server that cannot be reached.
    let unreachable = connect("http://alice:s3cr3t@127.0.0.1:9/analytics", false).await;
    let err = unreachable.health_check().await.err().unwrap();
    assert!(matches!(err, QdxError::Connection(_)), "{err}");
    assert!(!err.to_string().contains("s3cr3t"), "{err}");
}
