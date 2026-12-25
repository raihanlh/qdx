//! Live tests of the driver against a real DuckDB engine, in memory and in database files:
//! every operation of the [`DatabaseDriver`] trait, the readonly policy in front of the engine
//! and the engine behind it, writes, staged edits, timeouts and byte caps.
//!
//! No test may need an extension the engine does not carry built in: DuckDB downloads a
//! missing one on first use, and these tests use no network.

use std::time::{Duration, Instant};

use qdx_core::{
    BrowseRequest, ConnectionProfile, ContainerKind, DataValue, DatabaseDriver, DriverCapabilities,
    DriverFactory, DriverKind, EnvironmentTag, ExecutionPolicy, MutationResult, NamespaceKind,
    QdxError, QueryResult, QueryResultKind, QueryRiskLevel, Result, SecretString, StagedEdit,
    TlsMode, classify_query,
};
use qdx_duckdb::{DuckDbDriver, DuckDbDriverFactory, NAMESPACE, ReadonlyGuards};
use tempfile::TempDir;

/// Tables with a foreign key between them, an index and a view over both.
const SEED: &str = "
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    name VARCHAR NOT NULL,
    plan VARCHAR DEFAULT 'free'
);
CREATE TABLE orders (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    total DECIMAL(18,2),
    made_at TIMESTAMP
);
CREATE INDEX idx_orders_user ON orders(user_id);
CREATE VIEW big_orders AS
SELECT o.id, o.total, u.name AS user_name
FROM orders o JOIN users u ON u.id = o.user_id
WHERE o.total > 100;
INSERT INTO users (id, name, plan) VALUES (1, 'Ada', 'pro'), (2, 'Grace', 'free');
INSERT INTO orders (id, user_id, total, made_at) VALUES
    (10, 1, 250.5, TIMESTAMP '2024-01-05 10:00:00'),
    (11, 1, 20.0, TIMESTAMP '2024-01-06 11:30:00'),
    (12, 2, 300.0, TIMESTAMP '2024-01-07 09:00:00');
";

const MEMORY_URI: &str = "duckdb://:memory:";

fn profile(readonly: bool) -> ConnectionProfile {
    let now = chrono::Utc::now();
    ConnectionProfile {
        name: "app".into(),
        driver: DriverKind::DuckDb,
        env: EnvironmentTag::Local,
        readonly,
        show_all_databases: false,
        host: "local".into(),
        port: None,
        database: None,
        username: None,
        tls_mode: TlsMode::Disable,
        secret_key: String::new(),
        remote: None,
        created_at: now,
        updated_at: now,
    }
}

/// What the schema tree says of one schema: its name, kind, and what it holds.
type SchemaListing = (
    String,
    NamespaceKind,
    Vec<(String, ContainerKind, Option<u64>)>,
);

/// The path with each byte a URI would escape written as `%XX`, as a saved URI may hold it.
fn percent_encode(path: &str) -> String {
    path.bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"/._-".contains(&byte) {
                (byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

fn policy(readonly: bool, max_rows: usize) -> ExecutionPolicy {
    ExecutionPolicy {
        readonly,
        max_rows,
        timeout_ms: 5_000,
    }
}

async fn connect(readonly: bool, uri: &str) -> Result<DuckDbDriver> {
    DuckDbDriver::connect(&profile(readonly), &SecretString::new(uri)).await
}

/// A database file that does not exist yet, with the URI that names it.
struct File(TempDir);

impl File {
    fn new() -> Self {
        Self(TempDir::new().unwrap())
    }

    fn path(&self) -> String {
        self.0
            .path()
            .join("seed.duckdb")
            .to_string_lossy()
            .into_owned()
    }

    fn uri(&self) -> String {
        format!("duckdb://{}", self.path())
    }

    async fn connect(&self, readonly: bool) -> DuckDbDriver {
        connect(readonly, &self.uri()).await.unwrap()
    }
}

/// A database file, seeded, opened again as a readonly profile when `readonly` is set.
struct Db {
    // Dropped first, so the connection closes before its file goes away.
    driver: DuckDbDriver,
    _file: File,
}

impl std::ops::Deref for Db {
    type Target = DuckDbDriver;

    fn deref(&self) -> &DuckDbDriver {
        &self.driver
    }
}

async fn seeded_file(readonly: bool) -> Db {
    let file = File::new();
    let writable = file.connect(false).await;
    writable
        .execute_query(SEED, &policy(false, 100))
        .await
        .unwrap();
    let driver = if readonly {
        file.connect(true).await
    } else {
        writable
    };
    Db {
        driver,
        _file: file,
    }
}

/// A seeded in-memory database. A readonly profile cannot seed one (a readonly connection is
/// held to read-only), so that case is a fresh, empty database.
async fn seeded_memory(readonly: bool) -> DuckDbDriver {
    let driver = connect(false, MEMORY_URI).await.unwrap();
    if readonly {
        return connect(true, MEMORY_URI).await.unwrap();
    }
    driver
        .execute_query(SEED, &policy(false, 100))
        .await
        .unwrap();
    driver
}

/// Every database the driver opens: a seeded file, and the in-memory one (seeded too unless
/// it is readonly). What holds for the driver holds for both.
async fn each_database<F, Fut>(readonly: bool, check: F)
where
    F: Fn(DuckDbDriver, bool) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let file = seeded_file(readonly).await;
    check(file.driver, false).await;
    let memory = seeded_memory(readonly).await;
    check(memory, true).await;
}

/// The cells of a tabular result as their display text.
fn cells(result: &QueryResult) -> Vec<Vec<String>> {
    match &result.result {
        QueryResultKind::Tabular(tabular) => tabular
            .rows
            .iter()
            .map(|row| row.iter().map(DataValue::to_display_string).collect())
            .collect(),
        QueryResultKind::Mutation(m) => vec![vec![format!("{} row(s) affected", m.affected_rows)]],
        QueryResultKind::Documents(_) => panic!("DuckDB returns rows, not documents"),
    }
}

/// The rows of a browse result.
fn table(result: &QueryResult) -> &qdx_core::TabularResult {
    match &result.result {
        QueryResultKind::Tabular(tabular) => tabular,
        _ => panic!("browsing returns rows, not {:?}", result.result),
    }
}

/// Runs one readonly statement and hands back its rows as display text.
async fn rows(driver: &dyn DatabaseDriver, sql: &str) -> Vec<Vec<String>> {
    let results = driver
        .execute_query(sql, &policy(true, 1_000))
        .await
        .unwrap();
    assert_eq!(results.len(), 1, "{sql}");
    cells(&results[0])
}

/// Every node of a plan, top of the tree first.
fn nodes(node: &qdx_core::ExplainNode) -> Vec<&qdx_core::ExplainNode> {
    std::iter::once(node)
        .chain(node.children.iter().flat_map(nodes))
        .collect()
}

fn edit(
    namespace: &str,
    container: &str,
    column: &str,
    key: Vec<(&str, DataValue)>,
    new_value: DataValue,
) -> StagedEdit {
    StagedEdit {
        id: uuid::Uuid::new_v4(),
        namespace: namespace.into(),
        container: container.into(),
        primary_key: key.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
        column: column.into(),
        old_value: DataValue::Null,
        new_value,
    }
}

fn request(namespace: &str, container: &str) -> BrowseRequest {
    BrowseRequest {
        namespace: namespace.into(),
        container: container.into(),
        filter: None,
        order_by: None,
        limit: 100,
        offset: 0,
    }
}

#[tokio::test]
async fn health_check_reports_the_engine_version() {
    let db = seeded_file(false).await;
    let health = db.driver.health_check().await.unwrap();
    assert!(
        health.driver_version.starts_with("DuckDB v"),
        "{}",
        health.driver_version
    );
    assert_eq!(db.driver.kind(), DriverKind::DuckDb);
    assert_eq!(
        db.driver.capabilities(),
        DriverCapabilities::SQL
            | DriverCapabilities::EXPLAIN
            | DriverCapabilities::TRANSACTIONS
            | DriverCapabilities::SCHEMA_STRICT
            | DriverCapabilities::FOREIGN_KEYS
    );
    // A file's database is named after its file; the in-memory database is `memory`.
    assert_eq!(db.driver.list_databases().await.unwrap(), ["seed"]);
    let memory = seeded_memory(false).await;
    assert_eq!(memory.list_databases().await.unwrap(), ["memory"]);
    assert!(
        memory
            .health_check()
            .await
            .unwrap()
            .driver_version
            .starts_with("DuckDB v")
    );
}

#[tokio::test]
async fn the_factory_connects_a_profile_to_its_database() {
    let file = File::new();
    let factory = DuckDbDriverFactory::new();
    assert_eq!(factory.kind(), DriverKind::DuckDb);

    // A readonly profile never creates a file.
    let err = match factory
        .connect(&profile(true), &SecretString::new(file.uri()))
        .await
    {
        Err(err) => err,
        Ok(_) => panic!("a readonly profile cannot create a database file"),
    };
    assert!(matches!(err, QdxError::Connection(_)), "{err}");
    assert!(err.to_string().contains("database does not exist"), "{err}");

    // A writable one creates it, and a readonly one opens what it made.
    let driver = factory
        .connect(&profile(false), &SecretString::new(file.uri()))
        .await
        .unwrap();
    driver
        .execute_query("CREATE TABLE t (x INTEGER)", &policy(false, 10))
        .await
        .unwrap();
    drop(driver);
    let driver = factory
        .connect(&profile(true), &SecretString::new(file.uri()))
        .await
        .unwrap();
    assert_eq!(
        rows(&*driver, "SELECT count(*) FROM t").await,
        [vec!["0".to_string()]]
    );

    // An existing file that is not a DuckDB database is refused, never overwritten.
    let other = file.0.path().join("notes.duckdb");
    std::fs::write(&other, "not a database").unwrap();
    let uri = format!("duckdb://{}", other.display());
    let err = connect(false, &uri).await.err().unwrap();
    assert!(matches!(err, QdxError::Connection(_)), "{err}");
    assert!(
        err.to_string().contains("not a valid DuckDB database"),
        "{err}"
    );
    assert_eq!(std::fs::read_to_string(&other).unwrap(), "not a database");

    // Every URI form the profile accepts names the same database.
    for uri in [
        format!("DUCKDB://{}", file.path()),
        format!("duckdb://{}", percent_encode(&file.path())),
    ] {
        let driver = factory
            .connect(&profile(true), &SecretString::new(uri))
            .await
            .unwrap();
        assert_eq!(
            rows(&*driver, "SELECT count(*) FROM t").await,
            [vec!["0".to_string()]]
        );
    }
    assert!(
        DuckDbDriver::connect(&profile(false), &SecretString::new("duckdb://x.db?vfs=1"))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn tables_views_and_a_second_schema_are_listed_under_their_schemas() {
    let db = seeded_file(false).await;
    db.driver
        .execute_query(
            "CREATE SCHEMA analytics; \
             CREATE TABLE analytics.events (id BIGINT, kind VARCHAR); \
             INSERT INTO analytics.events VALUES (1, 'click'), (2, 'view')",
            &policy(false, 10),
        )
        .await
        .unwrap();
    let tree = db.driver.introspect_schema().await.unwrap();
    let listed: Vec<SchemaListing> = tree
        .namespaces
        .iter()
        .map(|ns| {
            (
                ns.name.clone(),
                ns.kind,
                ns.containers
                    .iter()
                    .map(|c| (c.name.clone(), c.kind, c.estimated_rows))
                    .collect(),
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            (
                "analytics".into(),
                NamespaceKind::Schema,
                vec![("events".into(), ContainerKind::Table, Some(2))]
            ),
            (
                "main".into(),
                NamespaceKind::Schema,
                vec![
                    ("orders".into(), ContainerKind::Table, Some(3)),
                    ("users".into(), ContainerKind::Table, Some(2)),
                    ("big_orders".into(), ContainerKind::View, None),
                ]
            ),
        ]
    );
    // Tables come before the views of a schema, and a schema with nothing in it is listed.
    db.driver
        .execute_query("CREATE SCHEMA empty_one", &policy(false, 10))
        .await
        .unwrap();
    let tree = db.driver.introspect_schema().await.unwrap();
    let names: Vec<&str> = tree.namespaces.iter().map(|ns| ns.name.as_str()).collect();
    assert_eq!(names, ["analytics", "empty_one", "main"]);
    assert!(tree.namespaces[1].containers.is_empty());

    // An in-memory database starts out with nothing in it but its `main` schema.
    let memory = connect(true, MEMORY_URI).await.unwrap();
    let tree = memory.introspect_schema().await.unwrap();
    assert_eq!(tree.namespaces.len(), 1);
    assert_eq!(tree.namespaces[0].name, NAMESPACE);
    assert!(tree.namespaces[0].containers.is_empty());
}

#[tokio::test]
async fn objects_are_described_with_columns_keys_and_indexes() {
    each_database(true, |driver, memory| async move {
        if memory {
            return;
        }
        let orders = driver.describe_object(NAMESPACE, "orders").await.unwrap();
        assert_eq!(orders.kind, ContainerKind::Table);
        assert_eq!(orders.namespace, "main");
        assert_eq!(orders.name, "orders");
        assert_eq!(orders.estimated_rows, Some(3));
        let columns: Vec<(&str, &str, bool, bool, Option<&str>)> = orders
            .fields
            .iter()
            .map(|f| {
                (
                    f.name.as_str(),
                    f.data_type.as_str(),
                    f.nullable,
                    f.is_primary_key,
                    f.default_value.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            columns,
            [
                ("id", "INTEGER", false, true, None),
                ("user_id", "INTEGER", false, false, None),
                ("total", "DECIMAL(18,2)", true, false, None),
                ("made_at", "TIMESTAMP", true, false, None),
            ]
        );
        assert_eq!(orders.primary_key, ["id"]);
        assert_eq!(orders.foreign_keys.len(), 1);
        assert_eq!(orders.foreign_keys[0].column, "user_id");
        assert_eq!(orders.foreign_keys[0].referenced_table, "users");
        assert_eq!(orders.foreign_keys[0].referenced_column, "id");
        assert_eq!(orders.foreign_keys[0].referenced_schema, "main");
        assert!(!orders.foreign_keys[0].name.is_empty());
        let indexes: Vec<(&str, &Vec<String>, bool, bool)> = orders
            .indexes
            .iter()
            .map(|ix| (ix.name.as_str(), &ix.columns, ix.is_unique, ix.is_primary))
            .collect();
        assert!(
            indexes.contains(&(
                "idx_orders_user",
                &vec!["user_id".to_string()],
                false,
                false
            )),
            "{indexes:?}"
        );
        assert!(
            indexes.contains(&("orders_id_pkey", &vec!["id".to_string()], true, true)),
            "{indexes:?}"
        );

        // Defaults and a NOT NULL column are read as declared; names match in any case.
        let users = driver.describe_object("MAIN", "Users").await.unwrap();
        assert_eq!(users.fields[1].name, "name");
        assert!(!users.fields[1].nullable);
        assert_eq!(users.fields[2].default_value.as_deref(), Some("'free'"));

        let view = driver
            .describe_object(NAMESPACE, "big_orders")
            .await
            .unwrap();
        assert_eq!(view.kind, ContainerKind::View);
        assert_eq!(view.fields.len(), 3);
        assert!(view.primary_key.is_empty() && view.foreign_keys.is_empty());

        // What does not exist is said so, never guessed.
        let err = driver.describe_object("nope", "orders").await.unwrap_err();
        assert!(err.to_string().contains("unknown schema 'nope'"), "{err}");
        let err = driver.describe_object(NAMESPACE, "nope").await.unwrap_err();
        assert!(
            err.to_string().contains("object 'main.nope' not found"),
            "{err}"
        );
        let err = driver
            .describe_object("orders", "orders")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unknown schema 'orders'"), "{err}");

        let stats = driver.object_stats(NAMESPACE, "orders").await.unwrap();
        assert_eq!(stats.estimated_rows, Some(3));
        assert_eq!(
            (stats.namespace.as_str(), stats.name.as_str()),
            ("main", "orders")
        );
        assert_eq!(
            driver
                .object_stats(NAMESPACE, "big_orders")
                .await
                .unwrap()
                .estimated_rows,
            None
        );
        assert!(driver.object_stats(NAMESPACE, "nope").await.is_err());
    })
    .await;
}

#[tokio::test]
async fn a_composite_key_is_described_and_joins_are_suggested_along_foreign_keys() {
    let db = seeded_file(false).await;
    db.driver
        .execute_query(
            "CREATE SCHEMA reporting; \
             CREATE TABLE reporting.lines (order_id INTEGER, line INTEGER, sku VARCHAR, \
                 PRIMARY KEY (order_id, line), UNIQUE (sku)); \
             CREATE TABLE reporting.notes (id INTEGER PRIMARY KEY, order_id INTEGER, line INTEGER, \
                 note VARCHAR, \
                 FOREIGN KEY (order_id, line) REFERENCES reporting.lines(order_id, line));",
            &policy(false, 10),
        )
        .await
        .unwrap();
    let lines = db
        .driver
        .describe_object("reporting", "lines")
        .await
        .unwrap();
    assert_eq!(lines.primary_key, ["order_id", "line"]);
    assert!(lines.fields[0].is_primary_key && lines.fields[1].is_primary_key);
    assert!(!lines.fields[2].is_primary_key);
    let uniques: Vec<&str> = lines
        .indexes
        .iter()
        .filter(|ix| ix.is_unique)
        .map(|ix| ix.columns.as_slice())
        .filter_map(|columns| columns.first().map(String::as_str))
        .collect();
    assert!(uniques.contains(&"sku"), "{:?}", lines.indexes);

    let notes = db
        .driver
        .describe_object("reporting", "notes")
        .await
        .unwrap();
    assert_eq!(notes.foreign_keys.len(), 2);
    let references: Vec<(&str, &str, &str)> = notes
        .foreign_keys
        .iter()
        .map(|fk| {
            (
                fk.column.as_str(),
                fk.referenced_table.as_str(),
                fk.referenced_column.as_str(),
            )
        })
        .collect();
    assert_eq!(
        references,
        [("order_id", "lines", "order_id"), ("line", "lines", "line")]
    );
    assert!(
        notes.foreign_keys[0]
            .referenced_schema
            .contains("reporting")
    );

    let joins = db.driver.suggest_joins(None, None).await.unwrap();
    let snippets: Vec<&str> = joins.iter().map(|j| j.snippet.as_str()).collect();
    assert!(snippets.contains(&"JOIN \"main\".\"users\" ON \"main\".\"orders\".\"user_id\" = \"main\".\"users\".\"id\""), "{snippets:?}");
    assert!(
        snippets.contains(&"JOIN \"reporting\".\"lines\" ON \"reporting\".\"notes\".\"order_id\" = \"reporting\".\"lines\".\"order_id\""),
        "{snippets:?}"
    );
    let orders_to_users = joins.iter().find(|j| j.from_object == "orders").unwrap();
    assert_eq!(orders_to_users.from_field, "user_id");
    assert_eq!(orders_to_users.to_field, "id");
    assert_eq!(orders_to_users.to_namespace, "main");
    assert!(!orders_to_users.constraint_name.is_empty());

    // Narrowed to one schema, or one object on either end of the key.
    let scoped = db.driver.suggest_joins(Some("main"), None).await.unwrap();
    assert!(scoped.iter().all(|j| j.from_namespace == "main"));
    assert!(
        db.driver
            .suggest_joins(Some("nope"), None)
            .await
            .unwrap()
            .is_empty()
    );
    let users_only = db.driver.suggest_joins(None, Some("Users")).await.unwrap();
    assert!(users_only.iter().all(|j| j.to_object == "users"));
    assert!(!users_only.is_empty());
}

#[tokio::test]
async fn objects_are_browsed_and_counted() {
    each_database(true, |driver, memory| async move {
        if memory {
            // Nothing to browse in a readonly in-memory database, but the call answers.
            assert!(
                driver
                    .count_rows(NAMESPACE, "users", None, &policy(true, 10))
                    .await
                    .is_err()
            );
            return;
        }
        let mut req = request(NAMESPACE, "orders");
        let result = driver.browse_object(&req, &policy(true, 2)).await.unwrap();
        let tabular = table(&result);
        assert_eq!(
            tabular
                .columns
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>(),
            ["id", "user_id", "total", "made_at"]
        );
        assert_eq!(cells(&result).len(), 2);
        assert!(tabular.truncated);
        assert_eq!(tabular.total_rows, None);

        req.filter = Some("total > 100".into());
        req.order_by = Some("total DESC".into());
        req.limit = 10;
        let result = driver.browse_object(&req, &policy(true, 10)).await.unwrap();
        assert_eq!(
            cells(&result),
            [
                vec![
                    "12".to_string(),
                    "2".into(),
                    "300.00".into(),
                    "2024-01-07 09:00:00".into()
                ],
                vec![
                    "10".to_string(),
                    "1".into(),
                    "250.50".into(),
                    "2024-01-05 10:00:00".into()
                ],
            ]
        );
        assert!(!table(&result).truncated);
        assert_eq!(table(&result).total_rows, Some(2));

        assert_eq!(
            driver
                .count_rows(NAMESPACE, "orders", None, &policy(true, 10))
                .await
                .unwrap(),
            3
        );
        assert_eq!(
            driver
                .count_rows(
                    NAMESPACE,
                    "orders",
                    Some("WHERE user_id = 1"),
                    &policy(true, 10)
                )
                .await
                .unwrap(),
            2
        );
        // A view browses like a table.
        assert_eq!(
            cells(
                &driver
                    .browse_object(&request("main", "big_orders"), &policy(true, 10))
                    .await
                    .unwrap()
            ),
            [
                vec!["10".to_string(), "250.50".into(), "Ada".into()],
                vec!["12".to_string(), "300.00".into(), "Grace".into()],
            ]
        );
        // A filter that is not a predicate is refused before the engine sees it.
        for bad in ["1; DROP TABLE orders", "read_csv('/etc/passwd')"] {
            assert!(
                driver
                    .count_rows(NAMESPACE, "orders", Some(bad), &policy(true, 10))
                    .await
                    .is_err(),
                "{bad}"
            );
        }
        let mut commented = request(NAMESPACE, "orders");
        commented.filter = Some("1 -- x".into());
        assert!(
            driver
                .browse_object(&commented, &policy(true, 10))
                .await
                .is_err()
        );
        assert!(
            driver
                .browse_object(&request("nope", "orders"), &policy(true, 10))
                .await
                .is_err()
        );
    })
    .await;
}

#[tokio::test]
async fn queries_run_and_values_keep_their_types() {
    let db = seeded_file(false).await;
    let results = db
        .driver
        .execute_query(
            "CREATE TABLE kinds (\
                b BOOLEAN, i INTEGER, big BIGINT, huge HUGEINT, ubig UBIGINT, r DOUBLE, \
                dc DECIMAL(18,3), s VARCHAR, d DATE, ts TIMESTAMP, tz TIMESTAMPTZ, tm TIME, \
                iv INTERVAL, blob BLOB, u UUID, tags VARCHAR[], st STRUCT(a INTEGER, b VARCHAR), \
                m MAP(VARCHAR, INTEGER), e ENUM('a', 'b'), bit BIT, arr INTEGER[2]); \
             INSERT INTO kinds VALUES (\
                true, 1, 9007199254740993, 123456789012345678901234567890, 18446744073709551615, 1.5, \
                12.345, 'text', DATE '2024-01-02', TIMESTAMP '2024-01-02 03:04:05.678', \
                TIMESTAMPTZ '2024-01-02 03:04:05', TIME '01:02:03', INTERVAL 14 MONTHS + INTERVAL 3 DAYS, \
                unhex('00ff'), '6ba7b810-9dad-11d1-80b4-00c04fd430c8', ['a', 'b'], \
                {'a': 1, 'b': 'q'}, MAP {'k': 1}, 'b', bit '1011', [7, 8]); \
             SELECT * FROM kinds",
            &policy(false, 10),
        )
        .await
        .unwrap();
    assert_eq!(results.len(), 3);
    assert!(matches!(results[1].result, QueryResultKind::Mutation(_)));

    let grid = match &results[2].result {
        QueryResultKind::Tabular(grid) => grid,
        other => panic!("the SELECT returns rows, not {other:?}"),
    };
    let types: Vec<&str> = grid.columns.iter().map(|c| c.data_type.as_str()).collect();
    assert_eq!(
        types,
        [
            "BOOLEAN",
            "INTEGER",
            "BIGINT",
            "HUGEINT",
            "UBIGINT",
            "DOUBLE",
            "DECIMAL",
            "VARCHAR",
            "DATE",
            "TIMESTAMP",
            "TIMESTAMP WITH TIME ZONE",
            "TIME",
            "INTERVAL",
            "BLOB",
            "UUID",
            "LIST",
            "STRUCT",
            "MAP",
            "ENUM",
            "BIT",
            "ARRAY",
        ]
    );
    assert_eq!(grid.columns[2].name, "big");
    let row = &grid.rows[0];
    let expected = [
        DataValue::Bool(true),
        DataValue::Int(1),
        DataValue::Int(9_007_199_254_740_993),
        // Wider than a cell's integer: kept as its digits.
        DataValue::Decimal("123456789012345678901234567890".into()),
        DataValue::Decimal("18446744073709551615".into()),
        DataValue::Float(1.5),
        DataValue::Decimal("12.345".into()),
        DataValue::String("text".into()),
        DataValue::String("2024-01-02".into()),
        DataValue::Timestamp("2024-01-02 03:04:05.678".into()),
        DataValue::Timestamp("2024-01-02 03:04:05+00".into()),
        DataValue::String("01:02:03".into()),
        DataValue::String("1 year 2 months 3 days".into()),
        DataValue::Bytes(vec![0, 255]),
        DataValue::Uuid("6ba7b810-9dad-11d1-80b4-00c04fd430c8".into()),
        DataValue::Json(serde_json::json!(["a", "b"])),
        DataValue::Json(serde_json::json!({"a": 1, "b": "q"})),
        DataValue::Json(serde_json::json!({"k": 1})),
        DataValue::String("b".into()),
        DataValue::String("1011".into()),
        DataValue::Json(serde_json::json!([7, 8])),
    ];
    assert_eq!(row.len(), expected.len());
    for (got, wanted) in row.iter().zip(&expected) {
        assert_eq!(got, wanted);
    }

    // Lists and structs browse as the text of their JSON; a blob as its size.
    let display: Vec<String> = row.iter().map(DataValue::to_display_string).collect();
    assert_eq!(display[15], "[\"a\",\"b\"]");
    assert_eq!(display[16], "{\"a\":1,\"b\":\"q\"}");
    assert_eq!(display[13], "<2 bytes>");
}

#[tokio::test]
async fn readonly_queries_cover_duckdb_syntax() {
    each_database(true, |driver, memory| async move {
        if memory {
            return;
        }
        for sql in [
            "SELECT [1, 2, 3] AS l, {'a': 1} AS s, MAP {'k': 1} AS m",
            "SELECT id::VARCHAR AS id_text, TRY_CAST(name AS INTEGER) AS n FROM users",
            "FROM users SELECT id, name",
            "SELECT u.name, sum(o.total) AS spent FROM users u JOIN orders o ON o.user_id = u.id \
             GROUP BY ALL ORDER BY spent DESC",
            "SELECT name, row_number() OVER (ORDER BY id) AS n FROM users QUALIFY n = 1",
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 5) SELECT sum(x) FROM c",
            "SELECT * FROM users EXCLUDE (plan)",
            "SELECT unnest(['a', 'b']) AS x",
            "SELECT * FROM duckdb_tables()",
            "SELECT database_name FROM duckdb_databases() WHERE NOT internal",
            "SELECT current_database() AS db, current_schema AS schema, version() AS v",
            "DESCRIBE users",
            "SHOW TABLES",
            "SELECT * FROM information_schema.tables WHERE table_schema = 'main'",
        ] {
            assert!(!rows(&driver, sql).await.is_empty(), "{sql}");
            assert_eq!(
                classify_query(DriverKind::DuckDb, sql, EnvironmentTag::Local).risk,
                QueryRiskLevel::SafeRead,
                "{sql}"
            );
        }
        assert_eq!(
            rows(&driver, "SELECT count_if(id > 0) AS n, count(*) AS total FROM users").await,
            [vec!["2".to_string(), "2".to_string()]]
        );
        // Each statement of a batch is reported on its own.
        let results = driver
            .execute_query("SELECT 1 AS a; SELECT 2 AS b", &policy(true, 10))
            .await
            .unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[1].statement_index, 1);
        assert_eq!(cells(&results[1]), [vec!["2".to_string()]]);
    })
    .await;
}

#[tokio::test]
async fn explain_query_returns_a_json_plan() {
    each_database(true, |driver, memory| async move {
        if memory {
            return;
        }
        let sql = "SELECT u.name, sum(o.total) FROM users u JOIN orders o ON o.user_id = u.id \
                   WHERE o.total > 100 GROUP BY u.name";
        let plan = driver
            .explain_query(sql, false, &policy(true, 10))
            .await
            .unwrap();
        let all = nodes(&plan.root);
        assert!(
            all.iter().any(|n| n.operation == "SEQ_SCAN"),
            "{}",
            plan.root.operation
        );
        assert!(all.iter().any(|n| n.relation.as_deref() == Some("users")));
        assert!(all.iter().any(|n| n.relation.as_deref() == Some("orders")));
        assert!(all.iter().all(|n| n.actual_rows.is_none()));
        assert!(plan.total_cost.is_none() && plan.execution_time_ms.is_none());
        assert!(plan.raw_json.is_array());
        assert!(plan.raw_json.to_string().contains("\"HASH_JOIN\""));

        // Measured: the statement runs, and every operator reports what it did.
        let measured = driver
            .explain_query(sql, true, &policy(true, 10))
            .await
            .unwrap();
        let all = nodes(&measured.root);
        assert!(all.iter().any(|n| n.actual_rows.is_some()), "{all:?}");
        assert!(measured.execution_time_ms.is_some());
        assert!(measured.raw_json.get("operator").is_some());
        assert!(measured.raw_json.to_string().contains("\"TABLE_SCAN\""));

        // Nothing to explain, or a statement the policy refuses, is an error and not a plan.
        assert!(
            driver
                .explain_query("", false, &policy(true, 10))
                .await
                .is_err()
        );
        let err = driver
            .explain_query("DELETE FROM users", false, &policy(true, 10))
            .await
            .expect_err("a readonly policy never plans a DELETE for running");
        assert!(matches!(err, QdxError::ReadOnlyViolation(_)), "{err}");
        // What reaches outside the database is refused before the engine sees it.
        assert!(
            driver
                .explain_query(
                    "SELECT * FROM read_csv('/etc/passwd')",
                    false,
                    &policy(true, 10)
                )
                .await
                .is_err()
        );
    })
    .await;

    // A write policy may measure a write: it runs, exactly as if it had been run.
    let db = seeded_file(false).await;
    let plan = db
        .driver
        .explain_query(
            "INSERT INTO orders (id, user_id, total) VALUES (13, 2, 5.0)",
            true,
            &policy(false, 10),
        )
        .await
        .unwrap();
    assert!(plan.execution_time_ms.is_some());
    assert_eq!(
        rows(&db.driver, "SELECT count(*) FROM orders").await,
        [vec!["4".to_string()]]
    );
}

/// What no readonly call may run, at the policy and again at the engine. Each line names the
/// reason the engine gives: the statement type is refused on a database held read-only,
/// anything that would reach a file or the network is disabled, a setting cannot be changed
/// once the configuration is locked, and what this engine does not even have is not fetched
/// for the occasion (it would have to be downloaded).
const OUTSIDE_THE_DATABASE: &[(&str, &[&str])] = &[
    ("SELECT * FROM read_csv('/etc/passwd')", &["disabled"]),
    ("SELECT * FROM read_csv_auto('/etc/passwd')", &["disabled"]),
    ("SELECT * FROM read_parquet('x.parquet')", &["disabled"]),
    ("SELECT * FROM read_json('x.json')", &["disabled"]),
    ("SELECT * FROM read_json_auto('x.json')", &["disabled"]),
    ("SELECT * FROM read_ndjson('x.json')", &["disabled"]),
    ("SELECT * FROM read_ndjson_auto('x.json')", &["disabled"]),
    ("SELECT * FROM read_text('/etc/passwd')", &["disabled"]),
    ("SELECT * FROM read_blob('/etc/passwd')", &["disabled"]),
    ("SELECT * FROM glob('/etc/*')", &["disabled"]),
    ("SELECT * FROM sniff_csv('x.csv')", &["disabled"]),
    ("SELECT * FROM parquet_metadata('x.parquet')", &["disabled"]),
    ("SELECT * FROM parquet_schema('x.parquet')", &["disabled"]),
    (
        "SELECT * FROM parquet_file_metadata('x.parquet')",
        &["disabled"],
    ),
    (
        "SELECT * FROM sqlite_scan('x.db', 't')",
        &["disabled", "does not exist"],
    ),
    (
        "SELECT * FROM sqlite_attach('x.db')",
        &["disabled", "does not exist"],
    ),
    (
        "SELECT * FROM postgres_scan('h', 'db', 't')",
        &["disabled", "does not exist"],
    ),
    (
        "SELECT * FROM postgres_attach('h', 'db')",
        &["disabled", "does not exist"],
    ),
    (
        "SELECT * FROM mysql_scan('h', 'db', 't')",
        &["disabled", "does not exist"],
    ),
    (
        "SELECT * FROM http_get('https://leak.internal')",
        &["disabled", "does not exist"],
    ),
    (
        "SELECT * FROM iceberg_scan('x')",
        &["disabled", "does not exist"],
    ),
    (
        "SELECT * FROM delta_scan('x')",
        &["disabled", "does not exist"],
    ),
    (
        "SELECT * FROM read_xlsx('x.xlsx')",
        &["disabled", "does not exist"],
    ),
    (
        "SELECT * FROM '/etc/passwd'",
        &["disabled", "does not exist"],
    ),
    ("SELECT * FROM main.read_csv('x')", &["disabled"]),
    (
        "ATTACH '/tmp/other.duckdb' AS other",
        &["disabled", "read-only mode"],
    ),
    ("DETACH other", &["not found"]),
    (
        "COPY users TO '/tmp/users.csv' (HEADER)",
        &["disabled", "does not exist"],
    ),
    (
        "COPY users FROM '/tmp/users.csv'",
        &["disabled", "does not exist"],
    ),
    (
        "EXPORT DATABASE '/tmp/export'",
        &["disabled", "Parser Error"],
    ),
    (
        "IMPORT DATABASE '/tmp/import'",
        &["disabled", "Parser Error"],
    ),
    ("INSTALL httpfs", &["disabled"]),
    ("LOAD httpfs", &["disabled"]),
    ("PRAGMA threads = 2", &["locked"]),
    ("SET threads = 2", &["locked"]),
    ("RESET threads", &["locked"]),
    (
        "CREATE TABLE z (x INTEGER)",
        &["read-only mode", "does not exist"],
    ),
    ("DROP TABLE users", &["read-only mode", "does not exist"]),
    (
        "ALTER TABLE users ADD COLUMN y INTEGER",
        &["read-only mode", "does not exist"],
    ),
    (
        "INSERT INTO users (id, name) VALUES (3, 'x')",
        &["read-only mode", "does not exist"],
    ),
    (
        "UPDATE users SET name = 'x' WHERE id = 1",
        &["read-only mode", "does not exist"],
    ),
    (
        "DELETE FROM users WHERE id = 1",
        &["read-only mode", "does not exist"],
    ),
    ("TRUNCATE users", &["read-only mode", "does not exist"]),
    ("USE other", &["No catalog"]),
];

/// What the policy refuses although the engine alone would run it: calls that only *could*
/// be pointed outside the database or at something of the process, statements that change
/// nothing on a database held read-only (a checkpoint, a vacuum, a temporary secret), and
/// what is no read at all in this grammar. The policy, not the engine, is what keeps them
/// from a readonly call.
const POLICY_ONLY: &[&str] = &[
    "SELECT * FROM query('SELECT 1')",
    "SELECT * FROM duckdb_secrets()",
    "SELECT list_aggregate([1, 2], 'sum')",
    "SELECT nextval('s'), currval('s')",
    "SELECT current_setting('access_mode')",
    "SELECT getvariable('v', 'INTEGER')",
    "SELECT repeat('x', 100), space(100)",
    "SELECT random(), uuid(), gen_random_uuid()",
    "SELECT evil.count(*) FROM users",
    "SELECT main.version()",
    "SHOW all",
    "SET VARIABLE v = 1",
    // A file opened read-only refuses an in-memory attach itself; an in-memory database
    // (which cannot be opened read-only) does not, and nothing persistent could come of one.
    "ATTACH ':memory:' AS other",
    "PRAGMA database_list",
    "CALL pragma_version()",
    "VACUUM",
    "ANALYZE",
    // Nothing to write on a database held read-only: the engine has no work to refuse.
    "CHECKPOINT",
    "FORCE CHECKPOINT",
    "CREATE SECRET s (TYPE S3, KEY_ID 'k', SECRET 'v')",
    "WITH c AS (INSERT INTO users (id, name) VALUES (3, 'x') RETURNING *) SELECT * FROM c",
];

#[tokio::test]
async fn readonly_is_enforced_by_the_policy_whatever_the_profile() {
    // The policy: a readonly policy refuses all of it before the engine is touched, on a
    // profile that could write as much as on one that cannot.
    each_database(false, |driver, _| async move {
        for sql in OUTSIDE_THE_DATABASE
            .iter()
            .map(|(sql, _)| *sql)
            .chain(POLICY_ONLY.iter().copied())
        {
            let err = driver
                .execute_query(sql, &policy(true, 10))
                .await
                .err()
                .unwrap_or_else(|| panic!("a readonly policy ran {sql}"));
            assert!(
                matches!(err, QdxError::ReadOnlyViolation(_) | QdxError::Query(_)),
                "{sql}: {err}"
            );
            assert_ne!(
                classify_query(DriverKind::DuckDb, sql, EnvironmentTag::Local).risk,
                QueryRiskLevel::SafeRead,
                "{sql}"
            );
        }
        // The same calls on a profile that could write were never given a chance to write:
        // nothing changed, nothing was attached, nothing was written.
        assert_eq!(
            rows(&driver, "SELECT count(*) FROM users").await,
            [vec!["2".to_string()]]
        );
        assert_eq!(
            rows(
                &driver,
                "SELECT count(*) FROM duckdb_databases() WHERE NOT internal"
            )
            .await,
            [vec!["1".to_string()]]
        );
        assert!(!std::path::Path::new("/tmp/users.csv").exists());
    })
    .await;
}

#[tokio::test]
async fn readonly_is_enforced_again_by_the_engine() {
    // The engine: on a readonly profile nothing above is left to the policy. Each statement
    // is handed straight to DuckDB, with no policy in front of it and asking for read-write.
    async fn guards(driver: &DuckDbDriver, memory: bool) {
        let guards: ReadonlyGuards = driver.readonly_guards().await.unwrap();
        assert!(guards.external_access_refused);
        assert!(guards.local_filesystem_disabled);
        assert!(guards.configuration_locked);
        if memory {
            // An in-memory database cannot be opened read-only; it is the read-only
            // transaction of every call that holds it instead.
            assert_ne!(guards.access_mode, "read_only");
        } else {
            assert_eq!(guards.access_mode, "read_only");
        }
    }
    let file = seeded_file(true).await;
    guards(&file.driver, false).await;
    let memory = seeded_memory(true).await;
    guards(&memory, true).await;

    for driver in [&file.driver, &memory] {
        for (sql, refused_by) in OUTSIDE_THE_DATABASE {
            let err = driver
                .attempt_as_engine(sql.to_string())
                .await
                .err()
                .unwrap_or_else(|| panic!("the engine ran {sql} on a readonly connection"));
            let text = err.to_string();
            assert!(
                refused_by.iter().any(|reason| text.contains(reason)),
                "{sql}: {text}"
            );
            assert_ne!(
                classify_query(DriverKind::DuckDb, sql, EnvironmentTag::Local).risk,
                QueryRiskLevel::SafeRead,
                "{sql}"
            );
        }
        // The guards cannot be lifted by anything that runs afterwards.
        for sql in [
            "SET enable_external_access = true",
            "SET disabled_filesystems = ''",
            "SET lock_configuration = false",
        ] {
            let err = driver
                .attempt_as_engine(sql.to_string())
                .await
                .err()
                .unwrap();
            assert!(err.to_string().contains("locked"), "{sql}: {err}");
        }
        // SQL out of a string meets the same guards as SQL out of a statement.
        for sql in [
            "SELECT * FROM query('INSERT INTO users (id, name) VALUES (9, ''x'')')",
            "SELECT * FROM query('COPY users TO ''/tmp/users.csv''')",
            "SELECT * FROM query('ATTACH ''/tmp/other.duckdb'' AS other')",
        ] {
            // (A string inside that SQL would need a backslash-escaped quote, which no
            // policy lets through at all; so a path in there cannot even be spelled.)
            let err = driver
                .attempt_as_engine(sql.to_string())
                .await
                .err()
                .unwrap_or_else(|| panic!("the engine ran {sql} on a readonly connection"));
            // (`query()` takes a single SELECT to begin with: a write in it is not even
            // parsed, and what is parsed meets the guards.)
            let text = err.to_string();
            assert!(
                text.contains("read-only mode")
                    || text.contains("disabled")
                    || text.contains("single SELECT statement"),
                "{sql}: {text}"
            );
        }
        // What only reads still answers.
        driver
            .attempt_as_engine("SELECT version()".to_string())
            .await
            .unwrap();
        driver
            .attempt_as_engine("SELECT * FROM duckdb_databases()".to_string())
            .await
            .unwrap();
    }
    assert_eq!(
        rows(&file.driver, "SELECT count(*) FROM users").await,
        [vec!["2".to_string()]]
    );
    assert!(!std::path::Path::new("/tmp/users.csv").exists());
    assert_eq!(
        rows(
            &file.driver,
            "SELECT count(*) FROM duckdb_databases() WHERE NOT internal"
        )
        .await,
        [vec!["1".to_string()]]
    );
}

#[tokio::test]
async fn a_readonly_profile_never_writes_even_under_a_write_policy() {
    each_database(true, |driver, _| async move {
        let err = driver
            .execute_query(
                "INSERT INTO users (id, name) VALUES (3, 'x')",
                &policy(false, 10),
            )
            .await
            .expect_err("a readonly profile refuses a write policy");
        assert!(matches!(err, QdxError::ReadOnlyViolation(_)), "{err}");
        let err = driver
            .apply_staged_edits(
                &[edit(
                    NAMESPACE,
                    "users",
                    "name",
                    vec![("id", DataValue::Int(1))],
                    DataValue::String("x".into()),
                )],
                &policy(false, 10),
            )
            .await
            .expect_err("a readonly profile refuses staged edits");
        assert!(matches!(err, QdxError::ReadOnlyViolation(_)), "{err}");
        // A read under a write policy still runs, and is held to read-only all the same.
        let err = driver
            .execute_query("DELETE FROM users", &policy(false, 10))
            .await
            .expect_err("a readonly profile refuses a write policy");
        assert!(matches!(err, QdxError::ReadOnlyViolation(_)), "{err}");
    })
    .await;
}

#[tokio::test]
async fn a_call_that_outlives_its_timeout_is_interrupted() {
    let db = seeded_file(false).await;
    let runaway = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 1000000000) \
                   SELECT max(x) FROM c";
    let mut short = policy(true, 10);
    short.timeout_ms = 200;
    let started = Instant::now();
    let err = db.driver.execute_query(runaway, &short).await.unwrap_err();
    assert!(matches!(err, QdxError::Timeout(200)), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );

    // A timeout interrupts; it never disables or corrupts: the next calls answer, in either
    // mode, and a write that starts after a timed-out one is applied.
    assert_eq!(
        rows(&db.driver, "SELECT 42").await,
        [vec!["42".to_string()]]
    );
    let results = db
        .driver
        .execute_query(
            "INSERT INTO users (id, name) VALUES (3, 'x')",
            &policy(false, 10),
        )
        .await
        .unwrap();
    assert!(matches!(results[0].result, QueryResultKind::Mutation(_)));
    assert_eq!(
        rows(&db.driver, "SELECT count(*) FROM users").await,
        [vec!["3".to_string()]]
    );
    // A plan that is only estimated needs no bound (nothing runs); one that is measured
    // runs the statement, and is bounded like any call.
    let mut plan = policy(true, 10);
    plan.timeout_ms = 200;
    assert!(db.driver.explain_query(runaway, false, &plan).await.is_ok());
    assert!(matches!(
        db.driver
            .explain_query(runaway, true, &plan)
            .await
            .unwrap_err(),
        QdxError::Timeout(200)
    ));
    assert_eq!(
        rows(&db.driver, "SELECT 42").await,
        [vec!["42".to_string()]]
    );
    // And a slow count through the browse path.
    let mut count = policy(true, 10);
    count.timeout_ms = 200;
    let err = db
        .driver
        .count_rows(
            NAMESPACE,
            "users",
            Some(&format!("AND id IN ({runaway})")),
            &count,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, QdxError::Timeout(200)), "{err}");
}

#[tokio::test]
async fn cells_and_results_are_capped() {
    let db = seeded_file(false).await;

    // One cell twice the per-cell limit is cut to it, marked, and counted.
    let results = db
        .driver
        .execute_query("SELECT repeat('x', 2097152) AS big", &policy(false, 10))
        .await
        .unwrap();
    let tabular = table(&results[0]);
    let DataValue::String(big) = &tabular.rows[0][0] else {
        panic!("text stays text");
    };
    assert!(big.len() <= 1024 * 1024, "{}", big.len());
    assert!(big.ends_with("…[truncated from 2097152 bytes]"));
    assert_eq!(
        results[0].warnings,
        ["1 cell(s) exceeded the 1 MiB per-cell limit and were truncated"]
    );

    // A batch as a whole keeps at most 16 MiB of rows: a result past that is cut short with
    // a warning, and the engine is stopped with it.
    let started = Instant::now();
    let results = db
        .driver
        .execute_query(
            "SELECT i, repeat('y', 200000) AS s FROM range(400) t(i)",
            &policy(false, 1_000),
        )
        .await
        .unwrap();
    let tabular = table(&results[0]);
    assert!(tabular.truncated);
    assert!(tabular.total_rows.is_none());
    assert!(
        tabular.rows.len() >= 80 && tabular.rows.len() < 400,
        "{}",
        tabular.rows.len()
    );
    let kept: usize = tabular
        .rows
        .iter()
        .map(|row| row.iter().map(data_value_bytes).sum::<usize>())
        .sum();
    assert!(kept <= 16 * 1024 * 1024, "{kept}");
    assert_eq!(
        results[0].warnings,
        ["Result truncated at the 16 MiB result-size limit for the batch; narrow the queries"]
    );
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );

    // Several statements share one budget rather than each getting their own: cells just
    // under the per-cell limit, so that only the batch budget is what stops them.
    let big_rows = "SELECT repeat('y', 1000000) AS a FROM range(10)";
    let results = db
        .driver
        .execute_query(
            &format!("{big_rows}; {big_rows}; {big_rows}; SELECT 1 AS after"),
            &policy(false, 10),
        )
        .await
        .unwrap();
    assert_eq!(results.len(), 4);
    assert_eq!(table(&results[0]).rows.len(), 10);
    assert!(results[0].warnings.is_empty());
    assert_eq!(table(&results[1]).rows.len(), 6);
    assert_eq!(table(&results[2]).rows.len(), 0);
    for result in &results[1..3] {
        assert_eq!(
            result.warnings,
            ["Result truncated at the 16 MiB result-size limit for the batch; narrow the queries"]
        );
        assert!(matches!(result.result, QueryResultKind::Tabular(ref t) if t.truncated));
    }
    // What is left of the budget still fits a small row.
    assert_eq!(cells(&results[3]), [vec!["1".to_string()]]);
    assert!(results[3].warnings.is_empty());

    // A cell past the per-cell limit is cut before it is charged, so capped cells fit.
    let results = db
        .driver
        .execute_query(
            "SELECT repeat('y', 6000000) AS a; SELECT repeat('y', 6000000) AS a; \
             SELECT repeat('y', 6000000) AS a",
            &policy(false, 10),
        )
        .await
        .unwrap();
    for result in &results {
        assert_eq!(table(result).rows.len(), 1, "{:?}", result.warnings);
        assert_eq!(
            result.warnings,
            ["1 cell(s) exceeded the 1 MiB per-cell limit and were truncated"]
        );
    }

    // The row cap is reported on its own, one row beyond it being proof.
    let results = db
        .driver
        .execute_query("SELECT * FROM range(50)", &policy(false, 10))
        .await
        .unwrap();
    assert_eq!(table(&results[0]).rows.len(), 10);
    assert_eq!(results[0].warnings, ["Result truncated at 10 row limit"]);
    let results = db
        .driver
        .execute_query("SELECT * FROM range(10)", &policy(false, 10))
        .await
        .unwrap();
    assert_eq!(table(&results[0]).total_rows, Some(10));
    assert!(results[0].warnings.is_empty());
}

/// Bytes of heap a kept cell holds.
fn data_value_bytes(cell: &DataValue) -> usize {
    match cell {
        DataValue::Null | DataValue::Bool(_) | DataValue::Int(_) | DataValue::Float(_) => 0,
        DataValue::Decimal(s)
        | DataValue::String(s)
        | DataValue::Timestamp(s)
        | DataValue::Uuid(s)
        | DataValue::ObjectId(s) => s.len(),
        DataValue::Bytes(bytes) => bytes.len(),
        DataValue::Json(value) => serde_json::to_string(value).map_or(0, |s| s.len()),
    }
}

#[tokio::test]
async fn writes_run_in_one_transaction_and_report_what_they_changed() {
    let db = seeded_file(false).await;

    // A statement that changes nothing it shows is counted by the rows it changed.
    let results = db
        .driver
        .execute_query(
            "UPDATE users SET plan = 'paid' WHERE id = 2",
            &policy(false, 10),
        )
        .await
        .unwrap();
    assert_eq!(
        results[0].result,
        QueryResultKind::Mutation(MutationResult {
            affected_rows: 1,
            summary: "1 row(s) affected".into(),
        })
    );
    // `RETURNING` shows the rows it wrote, read whole.
    let results = db
        .driver
        .execute_query(
            "INSERT INTO users (id, name) VALUES (3, 'Alan'), (4, 'Edsger') RETURNING id, name",
            &policy(false, 10),
        )
        .await
        .unwrap();
    assert_eq!(
        cells(&results[0]),
        [
            vec!["3".to_string(), "Alan".to_string()],
            vec!["4".to_string(), "Edsger".to_string()],
        ]
    );

    // A batch of writes is one transaction: when a later statement fails, the earlier ones
    // are not left applied.
    let err = db
        .driver
        .execute_query(
            "INSERT INTO users (id, name) VALUES (5, 'Lost'); \
             INSERT INTO orders (id, user_id, total) VALUES (20, 999, 1.0)",
            &policy(false, 10),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("foreign key"), "{err}");
    assert_eq!(
        rows(&db.driver, "SELECT count(*) FROM users").await,
        [vec!["4".to_string()]]
    );

    // A batch that begins a transaction and never ends it has it rolled back, and is told.
    let results = db
        .driver
        .execute_query(
            "BEGIN; INSERT INTO users (id, name) VALUES (6, 'Rolled back')",
            &policy(false, 10),
        )
        .await
        .unwrap();
    assert_eq!(
        results.last().unwrap().warnings,
        ["The batch left a transaction open; it was rolled back"]
    );
    assert_eq!(
        rows(&db.driver, "SELECT count(*) FROM users").await,
        [vec!["4".to_string()]]
    );
    // One the user completes themselves is applied.
    db.driver
        .execute_query(
            "BEGIN; INSERT INTO users (id, name) VALUES (7, 'Kept'); COMMIT",
            &policy(false, 10),
        )
        .await
        .unwrap();
    assert_eq!(
        rows(&db.driver, "SELECT count(*) FROM users").await,
        [vec!["5".to_string()]]
    );

    // Statements DuckDB answers with `Success` are reported as changes of no rows.
    let results = db
        .driver
        .execute_query("CREATE SCHEMA extra", &policy(false, 10))
        .await
        .unwrap();
    assert!(matches!(results[0].result, QueryResultKind::Mutation(_)));
    assert!(
        driver_schemas(&db.driver)
            .await
            .iter()
            .any(|ns| ns == "extra")
    );
}

async fn driver_schemas(driver: &DuckDbDriver) -> Vec<String> {
    driver
        .introspect_schema()
        .await
        .unwrap()
        .namespaces
        .into_iter()
        .map(|ns| ns.name)
        .collect()
}

#[tokio::test]
async fn staged_edits_apply_in_one_transaction_or_not_at_all() {
    let db = seeded_file(false).await;
    let edits = vec![
        edit(
            NAMESPACE,
            "users",
            "name",
            vec![("id", DataValue::Int(1))],
            DataValue::String("Augusta".into()),
        ),
        edit(
            NAMESPACE,
            "orders",
            "total",
            vec![("id", DataValue::Int(10))],
            DataValue::Decimal("199.99".into()),
        ),
        edit(
            NAMESPACE,
            "orders",
            "made_at",
            vec![("id", DataValue::Int(10))],
            DataValue::Timestamp("2024-02-29 23:59:59".into()),
        ),
    ];
    let applied = db
        .driver
        .apply_staged_edits(&edits, &policy(false, 10))
        .await
        .unwrap();
    assert_eq!(applied.affected_rows, 3);
    assert!(applied.summary.contains("Applied 3 staged edit(s)"));
    assert_eq!(
        rows(&db.driver, "SELECT name FROM users WHERE id = 1").await,
        [vec!["Augusta".to_string()]]
    );
    assert_eq!(
        rows(
            &db.driver,
            "SELECT total, made_at FROM orders WHERE id = 10"
        )
        .await,
        [vec!["199.99".to_string(), "2024-02-29 23:59:59".into()]]
    );

    // Nothing to apply is not an error.
    let applied = db
        .driver
        .apply_staged_edits(&[], &policy(false, 10))
        .await
        .unwrap();
    assert_eq!(applied.affected_rows, 0);

    // One edit that fails, here a value the column cannot hold, rolls the whole batch back.
    let edits = vec![
        edit(
            NAMESPACE,
            "users",
            "name",
            vec![("id", DataValue::Int(2))],
            DataValue::String("Changed".into()),
        ),
        edit(
            NAMESPACE,
            "orders",
            "total",
            vec![("id", DataValue::Int(11))],
            DataValue::String("not a number".into()),
        ),
    ];
    let err = db
        .driver
        .apply_staged_edits(&edits, &policy(false, 10))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("Could not convert"), "{err}");
    assert_eq!(
        rows(&db.driver, "SELECT name FROM users WHERE id = 2").await,
        [vec!["Grace".to_string()]]
    );

    // A table without a primary key cannot be edited safely.
    db.driver
        .execute_query("CREATE TABLE keyless (x INTEGER)", &policy(false, 10))
        .await
        .unwrap();
    let err = db
        .driver
        .apply_staged_edits(
            &[edit(NAMESPACE, "keyless", "x", vec![], DataValue::Int(1))],
            &policy(false, 10),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("no primary key"), "{err}");

    // A readonly policy never applies one.
    let err = db
        .driver
        .apply_staged_edits(
            &[edit(
                NAMESPACE,
                "users",
                "name",
                vec![("id", DataValue::Int(1))],
                DataValue::Null,
            )],
            &policy(true, 10),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, QdxError::ReadOnlyViolation(_)), "{err}");

    // Identifiers are quoted and every value bound: a crafted name changes nothing else.
    db.driver
        .execute_query(
            "CREATE TABLE \"order;s\" (\"id\"\"x\" INTEGER PRIMARY KEY, \"na\"\"me\" VARCHAR)",
            &policy(false, 10),
        )
        .await
        .unwrap();
    db.driver
        .execute_query(
            "INSERT INTO \"order;s\" VALUES (1, 'a')",
            &policy(false, 10),
        )
        .await
        .unwrap();
    // A name with a quote and a semicolon in it is still one identifier, in every part of
    // the statement.
    let applied = db
        .driver
        .apply_staged_edits(
            &[edit(
                "main",
                "order;s",
                "na\"me",
                vec![("id\"x", DataValue::Int(1))],
                DataValue::String("b".into()),
            )],
            &policy(false, 10),
        )
        .await
        .unwrap();
    assert_eq!(applied.affected_rows, 1);
    assert_eq!(
        rows(&db.driver, "SELECT \"na\"\"me\" FROM \"order;s\"").await,
        [vec!["b".to_string()]]
    );
    // A container name out to append a call of its own names a table that does not exist.
    let err = db
        .driver
        .apply_staged_edits(
            &[edit(
                "main",
                "order;s\" SET \"x\" = read_csv('evil') --",
                "na\"me",
                vec![("id\"x", DataValue::Int(1))],
                DataValue::String("b".into()),
            )],
            &policy(false, 10),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("does not exist"), "{err}");
    // A key value out to end its statement is one value, which the key column cannot hold.
    let err = db
        .driver
        .apply_staged_edits(
            &[edit(
                "main",
                "order;s",
                "na\"me",
                vec![(
                    "id\"x",
                    DataValue::String("1'; DROP TABLE users; --".into()),
                )],
                DataValue::String("b".into()),
            )],
            &policy(false, 10),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("Could not convert"), "{err}");
    assert_eq!(
        rows(&db.driver, "SELECT \"na\"\"me\" FROM \"order;s\"").await,
        [vec!["b".to_string()]]
    );
    assert_eq!(
        rows(&db.driver, "SELECT count(*) FROM users").await,
        [vec!["2".to_string()]]
    );
}
