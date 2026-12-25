//! Live tests of the driver against real database files: every operation of the
//! [`DatabaseDriver`] trait, the readonly policy in front of the engine and the engine behind
//! it, writes, staged edits, timeouts and byte caps.

use std::time::{Duration, Instant};

use qdx_core::{
    BrowseRequest, ConnectionProfile, ContainerKind, DataValue, DatabaseDriver, DriverCapabilities,
    DriverFactory, DriverKind, EnvironmentTag, ExecutionPolicy, MutationResult, NamespaceKind,
    QdxError, QueryResult, QueryResultKind, QueryRiskLevel, Result, SecretString, StagedEdit,
    TlsMode, classify_query,
};
use qdx_sqlite::{NAMESPACE, ReadonlyGuards, SqliteDriver, SqliteDriverFactory};
use tempfile::NamedTempFile;

/// Tables with a foreign key between them, an index and a view over both.
const SEED: &str = "
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    plan TEXT DEFAULT 'free'
);
CREATE TABLE orders (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    total REAL
);
CREATE INDEX idx_orders_user ON orders(user_id);
CREATE VIEW big_orders AS
SELECT o.id, o.total, u.name AS user_name
FROM orders o JOIN users u ON u.id = o.user_id
WHERE o.total > 100;
INSERT INTO users (id, name, plan) VALUES (1, 'Ada', 'pro'), (2, 'Grace', 'free');
INSERT INTO orders (id, user_id, total) VALUES (10, 1, 250.5), (11, 1, 20.0), (12, 2, 300.0);
";

fn profile(readonly: bool) -> ConnectionProfile {
    let now = chrono::Utc::now();
    ConnectionProfile {
        name: "app".into(),
        driver: DriverKind::Sqlite,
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

fn policy(readonly: bool, max_rows: usize) -> ExecutionPolicy {
    ExecutionPolicy {
        readonly,
        max_rows,
        timeout_ms: 5_000,
    }
}

async fn connect(readonly: bool, uri: &str) -> Result<SqliteDriver> {
    SqliteDriver::connect(&profile(readonly), &SecretString::new(uri)).await
}

/// A database file, with the URI that names it.
struct File(NamedTempFile);

impl File {
    fn new() -> Self {
        Self(NamedTempFile::new().unwrap())
    }

    fn uri(&self) -> String {
        format!("sqlite://{}", self.0.path().display())
    }

    async fn connect(&self, readonly: bool) -> SqliteDriver {
        connect(readonly, &self.uri()).await.unwrap()
    }
}

/// A seeded database, opened again as a readonly profile when `readonly` is set.
struct Db {
    // Dropped first, so the connection closes before its file goes away.
    driver: SqliteDriver,
    _file: File,
}

async fn seeded(readonly: bool) -> Db {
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

/// The cells of a tabular result as their display text.
fn cells(result: &QueryResult) -> Vec<Vec<String>> {
    match &result.result {
        QueryResultKind::Tabular(tabular) => tabular
            .rows
            .iter()
            .map(|row| row.iter().map(DataValue::to_display_string).collect())
            .collect(),
        QueryResultKind::Mutation(m) => vec![vec![format!("{} row(s) affected", m.affected_rows)]],
        QueryResultKind::Documents(_) => panic!("SQLite returns rows, not documents"),
    }
}

/// The rows of a browse result.
fn tabular(result: &QueryResult) -> &qdx_core::TabularResult {
    match &result.result {
        QueryResultKind::Tabular(tabular) => tabular,
        _ => panic!("browsing returns rows, not {:?}", result.result),
    }
}

/// Runs one readonly statement and hands back its rows as display text.
async fn rows(driver: &SqliteDriver, sql: &str) -> Vec<Vec<String>> {
    let results = driver
        .execute_query(sql, &policy(true, 1_000))
        .await
        .unwrap();
    assert_eq!(results.len(), 1, "{sql}");
    cells(&results[0])
}

/// Every detail line of a plan, top of the tree first.
fn details(node: &qdx_core::ExplainNode) -> Vec<String> {
    node.detail
        .iter()
        .cloned()
        .chain(node.children.iter().flat_map(details))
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

#[tokio::test]
async fn health_check_reports_the_engine_version() {
    let db = seeded(false).await;
    let health = db.driver.health_check().await.unwrap();
    assert!(
        health.driver_version.starts_with("SQLite 3."),
        "{}",
        health.driver_version
    );
    assert_eq!(db.driver.kind(), DriverKind::Sqlite);
    assert_eq!(
        db.driver.capabilities(),
        DriverCapabilities::SQL
            | DriverCapabilities::EXPLAIN
            | DriverCapabilities::TRANSACTIONS
            | DriverCapabilities::SCHEMA_STRICT
            | DriverCapabilities::FOREIGN_KEYS
    );
    assert_eq!(db.driver.list_databases().await.unwrap(), ["main"]);
}

#[tokio::test]
async fn the_factory_connects_a_profile_to_its_database() {
    let file = File::new();
    let factory = SqliteDriverFactory::new();
    assert_eq!(factory.kind(), DriverKind::Sqlite);

    let driver = factory
        .connect(&profile(true), &SecretString::new(file.uri()))
        .await
        .unwrap();
    assert_eq!(driver.list_databases().await.unwrap(), ["main"]);

    // A stored URI that is not a SQLite database file is refused where the connection is
    // made, before anything is opened.
    let err = factory
        .connect(
            &profile(true),
            &SecretString::new("postgres://localhost/app"),
        )
        .await
        .err()
        .expect("a PostgreSQL URI is no SQLite database");
    assert!(matches!(err, QdxError::InvalidUri(_)), "{err}");
}

#[tokio::test]
async fn schema_introspection_lists_tables_and_views_under_main() {
    let db = seeded(true).await;
    let tree = db.driver.introspect_schema().await.unwrap();
    assert_eq!(tree.namespaces.len(), 1);
    let namespace = &tree.namespaces[0];
    assert_eq!(namespace.name, NAMESPACE);
    assert_eq!(namespace.kind, NamespaceKind::Schema);
    let listed: Vec<(&str, ContainerKind)> = namespace
        .containers
        .iter()
        .map(|c| (c.name.as_str(), c.kind))
        .collect();
    assert_eq!(
        listed,
        [
            ("big_orders", ContainerKind::View),
            ("orders", ContainerKind::Table),
            ("users", ContainerKind::Table),
        ]
    );
}

#[tokio::test]
async fn describe_object_reports_columns_keys_and_indexes() {
    let db = seeded(true).await;

    let users = db.driver.describe_object("main", "users").await.unwrap();
    assert_eq!(users.kind, ContainerKind::Table);
    let columns: Vec<(&str, &str, bool, bool)> = users
        .fields
        .iter()
        .map(|f| {
            (
                f.name.as_str(),
                f.data_type.as_str(),
                f.nullable,
                f.is_primary_key,
            )
        })
        .collect();
    assert_eq!(
        columns,
        [
            ("id", "INTEGER", false, true),
            ("name", "TEXT", false, false),
            ("plan", "TEXT", true, false),
        ]
    );
    assert_eq!(users.fields[2].default_value.as_deref(), Some("'free'"));
    assert_eq!(users.primary_key, ["id"]);
    assert!(users.foreign_keys.is_empty() && users.indexes.is_empty());

    let orders = db.driver.describe_object("MAIN", "orders").await.unwrap();
    assert_eq!(orders.namespace, "main");
    assert_eq!(orders.primary_key, ["id"]);
    let [key] = orders.foreign_keys.as_slice() else {
        panic!("orders has one foreign key: {:?}", orders.foreign_keys)
    };
    assert_eq!(key.name, "fk_orders_user_id");
    assert_eq!(key.column, "user_id");
    assert_eq!(
        (
            key.referenced_schema.as_str(),
            key.referenced_table.as_str(),
            key.referenced_column.as_str(),
        ),
        ("main", "users", "id")
    );
    let [index] = orders.indexes.as_slice() else {
        panic!("orders has one index: {:?}", orders.indexes)
    };
    assert_eq!(
        (
            index.name.as_str(),
            index.columns.as_slice(),
            index.is_unique,
            index.is_primary
        ),
        (
            "idx_orders_user",
            &["user_id".to_string()][..],
            false,
            false
        )
    );

    let view = db
        .driver
        .describe_object("main", "big_orders")
        .await
        .unwrap();
    assert_eq!(view.kind, ContainerKind::View);
    assert_eq!(
        view.fields
            .iter()
            .map(|f| f.name.as_str())
            .collect::<Vec<_>>(),
        ["id", "total", "user_name"]
    );
    assert!(view.indexes.is_empty() && view.primary_key.is_empty());

    // Unknown names are reported as such, and no schema but `main` exists.
    let err = db.driver.describe_object("main", "nope").await.unwrap_err();
    assert!(
        err.to_string().contains("object 'main.nope' not found"),
        "{err}"
    );
    for refused in [
        db.driver
            .describe_object("public", "users")
            .await
            .unwrap_err(),
        db.driver.object_stats("public", "users").await.unwrap_err(),
        db.driver
            .count_rows("public", "users", None, &policy(true, 10))
            .await
            .unwrap_err(),
        db.driver
            .browse_object(
                &BrowseRequest {
                    namespace: "public".into(),
                    container: "users".into(),
                    filter: None,
                    order_by: None,
                    limit: 10,
                    offset: 0,
                },
                &policy(true, 10),
            )
            .await
            .unwrap_err(),
    ] {
        assert!(
            refused.to_string().contains("only the 'main' schema"),
            "{refused}"
        );
    }

    // SQLite keeps no size per object; the rows are counted when asked.
    let stats = db.driver.object_stats("main", "orders").await.unwrap();
    assert_eq!(stats.estimated_rows, Some(3));
    assert!(stats.table_size_bytes.is_none() && stats.total_size_bytes.is_none());
}

#[tokio::test]
async fn foreign_keys_suggest_joins() {
    let db = seeded(true).await;
    let joins = db.driver.suggest_joins(None, None).await.unwrap();
    assert_eq!(joins.len(), 1);
    let join = &joins[0];
    assert_eq!(join.from_object, "orders");
    assert_eq!(join.from_field, "user_id");
    assert_eq!(join.to_object, "users");
    assert_eq!(join.to_field, "id");
    assert_eq!(join.constraint_name, "fk_orders_user_id");
    assert_eq!(
        join.snippet,
        r#"JOIN "main"."users" ON "main"."orders"."user_id" = "main"."users"."id""#
    );
    // Either side of the key answers to its name; anything else matches nothing.
    assert_eq!(
        db.driver
            .suggest_joins(Some("main"), Some("Users"))
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        db.driver
            .suggest_joins(Some("main"), Some("big_orders"))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        db.driver
            .suggest_joins(Some("public"), None)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn create_read_update_delete_run_through_the_policy_unchanged() {
    let db = seeded(false).await;

    // Each statement of a write batch is reported on its own.
    let results = db
        .driver
        .execute_query(
            "INSERT INTO users (id, name) VALUES (3, 'Linus');
             UPDATE users SET plan = 'pro' WHERE id = 2;
             DELETE FROM orders WHERE id = 11;",
            &policy(false, 100),
        )
        .await
        .unwrap();
    let reported: Vec<(usize, String)> = results
        .iter()
        .map(|r| {
            let QueryResultKind::Mutation(m) = &r.result else {
                panic!("a write reports what it changed: {:?}", r.result)
            };
            assert!(r.warnings.is_empty());
            (r.statement_index, m.summary.clone())
        })
        .collect();
    assert_eq!(
        reported,
        [
            (0, "1 row(s) affected".to_string()),
            (1, "1 row(s) affected".to_string()),
            (2, "1 row(s) affected".to_string()),
        ]
    );
    assert_eq!(
        rows(&db.driver, "SELECT name, plan FROM users ORDER BY id").await,
        [["Ada", "pro"], ["Grace", "pro"], ["Linus", "free"],]
    );

    // Schema changes change nothing they can count, and say so rather than repeating the
    // row count of the statement before them.
    let results = db
        .driver
        .execute_query(
            "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)",
            &policy(false, 100),
        )
        .await
        .unwrap();
    assert_eq!(cells(&results[0]), [["0 row(s) affected"]]);

    // A view over both tables, and a join along the foreign key, read back as they were
    // written.
    assert_eq!(
        rows(&db.driver, "SELECT * FROM big_orders ORDER BY id").await,
        [["10", "250.5", "Ada"], ["12", "300", "Grace"]]
    );
    assert_eq!(
        rows(
            &db.driver,
            "SELECT u.name, o.total FROM orders o JOIN users u ON u.id = o.user_id ORDER BY o.id"
        )
        .await,
        [["Ada", "250.5"], ["Grace", "300"]]
    );

    // Every kind of value SQLite holds comes back as what it is.
    let results = db
        .driver
        .execute_query(
            "SELECT 1, 1.5, 'text', x'ff41', NULL, 9223372036854775807",
            &policy(true, 10),
        )
        .await
        .unwrap();
    let QueryResultKind::Tabular(tabular) = &results[0].result else {
        panic!("a query returns rows")
    };
    assert_eq!(
        tabular
            .columns
            .iter()
            .map(|c| c.data_type.as_str())
            .collect::<Vec<_>>(),
        ["integer", "real", "text", "blob", "null", "integer"]
    );
    assert_eq!(
        tabular.rows,
        vec![vec![
            DataValue::Int(1),
            DataValue::Float(1.5),
            DataValue::String("text".into()),
            DataValue::Bytes(vec![0xff, 0x41]),
            DataValue::Null,
            DataValue::Int(i64::MAX),
        ]]
    );
    assert_eq!(tabular.total_rows, Some(1));
    assert!(!tabular.truncated && results[0].warnings.is_empty());
}

#[tokio::test]
async fn browse_object_and_count_rows_honour_the_filter_and_the_caps() {
    let db = seeded(true).await;
    let browse =
        |filter: Option<&str>, order_by: Option<&str>, limit: usize, offset: usize| BrowseRequest {
            namespace: "main".into(),
            container: "orders".into(),
            filter: filter.map(ToString::to_string),
            order_by: order_by.map(ToString::to_string),
            limit,
            offset,
        };

    let page = db
        .driver
        .browse_object(&browse(None, Some("id DESC"), 2, 0), &policy(true, 100))
        .await
        .unwrap();
    let tab = tabular(&page);
    assert_eq!(
        tab.columns
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>(),
        ["id", "user_id", "total"]
    );
    assert_eq!(cells(&page), [["12", "2", "300"], ["11", "1", "20"]]);
    assert!(tab.truncated && tab.total_rows.is_none());
    assert_eq!(page.warnings, ["Result truncated at 2 row limit"]);

    // The rest of the table is the next page, and it knows it is the last.
    let next = db
        .driver
        .browse_object(&browse(None, Some("id DESC"), 2, 2), &policy(true, 100))
        .await
        .unwrap();
    assert_eq!(cells(&next), [["10", "1", "250.5"]]);
    assert!(!tabular(&next).truncated && tabular(&next).total_rows == Some(1));
    assert!(next.warnings.is_empty());

    // A predicate narrows the browse.
    let filtered = db
        .driver
        .browse_object(
            &browse(Some("WHERE total > 100"), None, 10, 0),
            &policy(true, 100),
        )
        .await
        .unwrap();
    assert_eq!(tabular(&filtered).rows.len(), 2);
    assert_eq!(tabular(&filtered).total_rows, Some(2));
    assert_eq!(
        tabular(&filtered)
            .columns
            .iter()
            .map(|c| c.data_type.as_str())
            .collect::<Vec<_>>(),
        ["integer", "integer", "real"]
    );
    // A query of the caller's own is run as written, its LIMIT included.
    let limited = db
        .driver
        .browse_object(
            &browse(
                Some("SELECT id FROM orders ORDER BY id LIMIT 1"),
                None,
                10,
                0,
            ),
            &policy(true, 100),
        )
        .await
        .unwrap();
    assert_eq!(cells(&limited), [["10"]]);
    assert_eq!(tabular(&limited).total_rows, Some(1));

    // The policy's row cap bounds the browse whatever it asks for.
    let capped = db
        .driver
        .browse_object(&browse(None, None, 1_000, 0), &policy(true, 2))
        .await
        .unwrap();
    assert_eq!(tabular(&capped).rows.len(), 2);
    assert!(tabular(&capped).truncated && tabular(&capped).total_rows.is_none());

    // What a filter may not do: hide a second statement in itself, or anything but read.
    for (filter, order_by) in [
        (Some("1 = 1; DROP TABLE orders"), None),
        (
            Some("id IN (SELECT id FROM orders); DELETE FROM orders"),
            None,
        ),
        (Some("id IN (1) --"), None),
        (Some("load_extension('evil') IS NOT NULL"), None),
        (None, Some("id; DELETE FROM orders")),
        (None, Some("id; VACUUM INTO 'x'")),
    ] {
        let err = db
            .driver
            .browse_object(&browse(filter, order_by, 10, 0), &policy(true, 100))
            .await
            .unwrap_err();
        assert!(
            matches!(err, QdxError::ReadOnlyViolation(_) | QdxError::Query(_)),
            "{filter:?} {order:?}: {err}",
            order = order_by
        );
    }
    assert_eq!(
        db.driver
            .count_rows("main", "orders", None, &policy(true, 10))
            .await
            .unwrap(),
        3
    );
    assert_eq!(
        db.driver
            .count_rows(
                "main",
                "orders",
                Some("WHERE user_id = 1"),
                &policy(true, 10)
            )
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        db.driver
            .count_rows(
                "main",
                "orders",
                Some("user_id = (SELECT id FROM users WHERE name = 'Grace')"),
                &policy(true, 10)
            )
            .await
            .unwrap(),
        1
    );
    assert!(
        db.driver
            .count_rows(
                "main",
                "orders",
                Some("1 = 1; DROP TABLE orders"),
                &policy(true, 10)
            )
            .await
            .is_err()
    );
    assert_eq!(
        db.driver
            .count_rows("main", "orders", Some("1 = 1"), &policy(false, 10))
            .await
            .unwrap(),
        3
    );
}

#[tokio::test]
async fn explain_query_outlines_a_statement_without_running_it() {
    let db = seeded(true).await;
    let plan = db
        .driver
        .explain_query(
            "SELECT o.id FROM orders o JOIN users u ON u.id = o.user_id WHERE u.name = 'Ada'",
            false,
            &policy(true, 100),
        )
        .await
        .unwrap();
    // An outline: SQLite costs nothing out and measures nothing.
    assert!(plan.total_cost.is_none() && plan.execution_time_ms.is_none());
    let lines = details(&plan.root);
    assert_eq!(plan.root.operation, "QUERY PLAN");
    assert_eq!(plan.root.children.len(), 2);
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("SEARCH o USING") && line.contains("idx_orders_user")),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|line| line.starts_with("SCAN u")),
        "{lines:?}"
    );
    assert!(lines.iter().all(|line| !line.contains("250.5")));
    assert!(plan.raw_json.is_array());

    // A plan of a write is still only a plan; a readonly policy will not even outline one.
    db.driver
        .explain_query("DELETE FROM orders", false, &policy(false, 100))
        .await
        .unwrap();
    assert!(matches!(
        db.driver
            .explain_query("DELETE FROM orders", false, &policy(true, 100))
            .await
            .unwrap_err(),
        QdxError::ReadOnlyViolation(_)
    ));
    assert_eq!(
        db.driver
            .count_rows("main", "orders", None, &policy(true, 10))
            .await
            .unwrap(),
        3
    );
    // A read may not be explained past the readonly rules.
    assert!(matches!(
        db.driver
            .explain_query("SELECT load_extension('evil')", false, &policy(true, 100))
            .await
            .unwrap_err(),
        QdxError::ReadOnlyViolation(_)
    ));

    // SQLite cannot measure a plan, so it is not asked to pretend to.
    let err = db
        .driver
        .explain_query("SELECT * FROM orders", true, &policy(true, 100))
        .await
        .unwrap_err();
    assert!(matches!(err, QdxError::UnsupportedCapability(_)), "{err}");
}

#[tokio::test]
async fn readonly_refuses_every_change_before_the_engine_sees_it() {
    // Even on a profile that may write, a readonly policy lets nothing but reads through.
    let db = seeded(false).await;
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("copy.db");
    let written = dir.path().join("written");
    let before = rows(
        &db.driver,
        "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM orders)",
    )
    .await;

    for sql in [
        "INSERT INTO users (id, name) VALUES (9, 'X')".to_string(),
        "DELETE FROM users".to_string(),
        "UPDATE users SET plan = 'pro'".to_string(),
        "CREATE TABLE x (y)".to_string(),
        "DROP TABLE users".to_string(),
        "ALTER TABLE users ADD COLUMN extra TEXT".to_string(),
        "REPLACE INTO users (id, name) VALUES (9, 'X')".to_string(),
        "ATTACH DATABASE ':memory:' AS other".to_string(),
        "DETACH DATABASE other".to_string(),
        format!("VACUUM INTO '{}'", copy.display()),
        "VACUUM".to_string(),
        "PRAGMA user_version = 7".to_string(),
        "PRAGMA journal_mode = OFF".to_string(),
        "REINDEX".to_string(),
        "ANALYZE".to_string(),
        "SAVEPOINT sp".to_string(),
        "RELEASE SAVEPOINT sp".to_string(),
        "BEGIN".to_string(),
        "COMMIT".to_string(),
        "ROLLBACK".to_string(),
        "SELECT load_extension('evil')".to_string(),
        "SELECT evil.load_extension('evil')".to_string(),
        "SELECT fts3_tokenizer('simple')".to_string(),
        "SELECT readfile('/etc/hosts')".to_string(),
        format!("SELECT writefile('{}', 'x')", written.display()),
        "SELECT randomblob(1000000000)".to_string(),
        "SELECT sqlite_compileoption_get(1)".to_string(),
        "SELECT sqlite_compileoption_used('X')".to_string(),
        "SELECT sqlite_source_id()".to_string(),
        "SELECT 1; DELETE FROM users".to_string(),
        "SELECT * FROM users, (SELECT 1 UNION ALL SELECT load_extension('evil'))".to_string(),
        "SELECT 1 /* hidden */; PRAGMA user_version = 7".to_string(),
    ] {
        let err = db
            .driver
            .execute_query(&sql, &policy(true, 100))
            .await
            .unwrap_err();
        assert!(
            matches!(err, QdxError::ReadOnlyViolation(_) | QdxError::Query(_)),
            "{sql}: {err}"
        );
    }
    assert_eq!(
        rows(
            &db.driver,
            "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM orders)"
        )
        .await,
        before
    );
    assert!(!copy.exists() && !written.exists());

    // Staged edits and browse filters are held to the same rule.
    assert!(matches!(
        db.driver
            .apply_staged_edits(
                &[edit(
                    "main",
                    "users",
                    "plan",
                    vec![("id", DataValue::Int(1))],
                    DataValue::Null
                )],
                &policy(true, 100)
            )
            .await
            .unwrap_err(),
        QdxError::ReadOnlyViolation(_)
    ));

    // What the workbench and the history go by: none of it is ever a safe read.
    for sql in [
        "INSERT INTO users (id, name) VALUES (9, 'X')",
        "UPDATE users SET plan = 'pro' WHERE id = 1",
        "DELETE FROM users WHERE id = 1",
        "PRAGMA user_version = 7",
        "VACUUM",
        "REINDEX",
        "ANALYZE",
        "BEGIN",
        "SELECT load_extension('evil')",
        "SELECT fts3_tokenizer('simple')",
        "SELECT readfile('/etc/hosts')",
        "SELECT writefile('/tmp/qdx-evil', 'x')",
        "SELECT randomblob(16)",
        "SELECT sqlite_compileoption_get(1)",
        "SELECT sqlite_source_id()",
        "SELECT 1; DELETE FROM users",
    ] {
        let classified = classify_query(DriverKind::Sqlite, sql, EnvironmentTag::Local);
        assert_ne!(classified.risk, QueryRiskLevel::SafeRead, "{sql}");
    }
    assert_eq!(
        classify_query(
            DriverKind::Sqlite,
            "SELECT * FROM users WHERE id = 1",
            EnvironmentTag::Local
        )
        .risk,
        QueryRiskLevel::SafeRead
    );

    // What needs a typed confirmation before it runs.
    for (sql, verb) in [
        ("ATTACH DATABASE 'b.db' AS b", "ATTACH"),
        ("DETACH DATABASE b", "DETACH"),
        ("VACUUM INTO 'copy.db'", "VACUUM INTO"),
        ("DROP TABLE users", "DROP"),
        ("ALTER TABLE users DROP COLUMN plan", "ALTER DROP"),
        ("DELETE FROM users", "DELETE"),
        ("UPDATE users SET plan = 'pro'", "UPDATE"),
    ] {
        let classified = classify_query(DriverKind::Sqlite, sql, EnvironmentTag::Local);
        assert_eq!(classified.risk, QueryRiskLevel::Destructive, "{sql}");
        assert_eq!(classified.verb, verb, "{sql}");
    }
}

#[tokio::test]
async fn the_engine_holds_the_database_read_only_behind_the_policy() {
    // A profile that may write has its connection held read-only for every readonly call ...
    let writable = seeded(false).await;
    assert_eq!(
        writable.driver.readonly_guards().await.unwrap(),
        ReadonlyGuards {
            query_only: true,
            attached_limit: 0,
        }
    );
    // ... and one that may not never opens the file any other way.
    let locked = seeded(true).await;
    assert_eq!(
        locked.driver.readonly_guards().await.unwrap(),
        ReadonlyGuards {
            query_only: true,
            attached_limit: 0,
        }
    );

    // A readonly profile refuses a write even when the caller hands it a writable policy.
    for err in [
        locked
            .driver
            .execute_query(
                "INSERT INTO users (id, name) VALUES (9, 'X')",
                &policy(false, 100),
            )
            .await
            .unwrap_err(),
        locked
            .driver
            .apply_staged_edits(
                &[edit(
                    "main",
                    "users",
                    "plan",
                    vec![("id", DataValue::Int(1))],
                    DataValue::Null,
                )],
                &policy(false, 100),
            )
            .await
            .unwrap_err(),
    ] {
        assert!(matches!(err, QdxError::ReadOnlyViolation(_)), "{err}");
    }
    assert_eq!(
        rows(&locked.driver, "SELECT count(*) FROM users").await,
        [["2"]]
    );
    // It reads, browses, counts and explains as any connection does.
    assert_eq!(
        locked
            .driver
            .count_rows("main", "orders", None, &policy(true, 10))
            .await
            .unwrap(),
        3
    );
}

#[tokio::test]
async fn a_readonly_profile_never_creates_its_file() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.db");
    let uri = format!("sqlite://{}", missing.display());

    let err = connect(true, &uri).await.unwrap_err();
    assert!(matches!(err, QdxError::Connection(_)), "{err}");
    assert!(!missing.exists());

    // A profile that may write creates it, as the `sqlite3` shell does.
    let driver = connect(false, &uri).await.unwrap();
    assert!(missing.is_file());
    assert_eq!(rows(&driver, "SELECT 1").await, [["1"]]);
}

#[tokio::test]
async fn an_in_memory_database_lives_as_long_as_its_connection() {
    let driver = connect(false, "sqlite::memory:").await.unwrap();
    driver
        .execute_query(SEED, &policy(false, 100))
        .await
        .unwrap();
    // A readonly call on the same connection reads what a writable one wrote.
    assert_eq!(rows(&driver, "SELECT count(*) FROM users").await, [["2"]]);
    assert_eq!(driver.list_databases().await.unwrap(), ["main"]);
    // Another connection is another, empty database.
    let other = connect(false, "sqlite://:memory:").await.unwrap();
    assert!(
        other.introspect_schema().await.unwrap().namespaces[0]
            .containers
            .is_empty()
    );
}

#[tokio::test]
async fn a_runaway_query_stops_at_the_policy_timeout() {
    let db = seeded(false).await;
    let mut slow = policy(true, 100);
    slow.timeout_ms = 200;
    let runaway = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 1000000000) \
         SELECT max(x) FROM c";

    let started = Instant::now();
    let err = db.driver.execute_query(runaway, &slow).await.unwrap_err();
    assert!(matches!(err, QdxError::Timeout(200)), "{err}");
    assert!(started.elapsed() < Duration::from_secs(5));

    // The connection is handed on intact: nothing is left running or open.
    assert_eq!(rows(&db.driver, "SELECT 1").await, [["1"]]);

    // A write batch that runs out of time is rolled back whole.
    let mut slow_write = policy(false, 100);
    slow_write.timeout_ms = 200;
    let err = db
        .driver
        .execute_query(
            &format!(
                "INSERT INTO users (id, name) VALUES (3, 'Linus'); {runaway}; \
                 INSERT INTO users (id, name) VALUES (4, 'Four')"
            ),
            &slow_write,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, QdxError::Timeout(200)), "{err}");
    assert_eq!(
        rows(&db.driver, "SELECT count(*) FROM users").await,
        [["2"]]
    );

    // Metadata calls and counts are bounded the same way.
    let err = db
        .driver
        .count_rows(
            "main",
            "orders",
            Some("id IN (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 1000000000) SELECT x FROM c)"),
            &slow,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, QdxError::Timeout(200)), "{err}");
}

#[tokio::test]
async fn oversized_cells_and_results_are_capped() {
    let db = seeded(false).await;

    // A cell of 2 MiB is cut to 1 MiB, and the result says so.
    let results = db
        .driver
        .execute_query(
            "SELECT length(x), x FROM (SELECT printf('%.*c', 2097152, 'x') AS x)",
            &policy(true, 100),
        )
        .await
        .unwrap();
    let QueryResultKind::Tabular(tabular) = &results[0].result else {
        panic!("a query returns rows")
    };
    assert_eq!(tabular.columns[1].data_type, "text");
    assert_eq!(tabular.rows[0][0], DataValue::Int(2 * 1024 * 1024));
    let DataValue::String(cell) = &tabular.rows[0][1] else {
        panic!("text stays text")
    };
    assert!(cell.len() <= 1024 * 1024, "{}", cell.len());
    assert!(
        cell.starts_with("xxxx") && cell.ends_with(']'),
        "{}",
        &cell[cell.len() - 40..]
    );
    assert_eq!(
        results[0].warnings,
        ["1 cell(s) exceeded the 1 MiB per-cell limit and were truncated"]
    );

    // Forty such rows overrun the 16 MiB a batch may keep: the result stops there.
    let results = db
        .driver
        .execute_query(
            "SELECT printf('%.*c', 1048577, 'x') AS x FROM (\
             WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 40) SELECT x FROM n)",
            &policy(true, 1_000),
        )
        .await
        .unwrap();
    let QueryResultKind::Tabular(tabular) = &results[0].result else {
        panic!("a query returns rows")
    };
    assert!(
        (14..40).contains(&tabular.rows.len()),
        "{} rows kept",
        tabular.rows.len()
    );
    assert!(tabular.truncated && tabular.total_rows.is_none());
    assert_eq!(results[0].warnings.len(), 2, "{:?}", results[0].warnings);
    assert!(
        results[0].warnings[0].ends_with("exceeded the 1 MiB per-cell limit and were truncated"),
        "{}",
        results[0].warnings[0]
    );
    assert_eq!(
        results[0].warnings[1],
        "Result truncated at the 16 MiB result-size limit for the batch; narrow the queries"
    );
}

#[tokio::test]
async fn a_write_that_returns_rows_still_runs_to_its_end() {
    let db = seeded(false).await;
    let results = db
        .driver
        .execute_query(
            "INSERT INTO orders (id, user_id, total) \
             WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 50) \
             SELECT 100 + x, 1, 1.0 FROM n \
             RETURNING id",
            &policy(false, 5),
        )
        .await
        .unwrap();
    assert_eq!(cells(&results[0]).len(), 5);
    assert_eq!(results[0].warnings, ["Result truncated at 5 row limit"]);
    // Only five rows were kept, but all fifty orders were inserted: the statement was read
    // to its end, since it does its work as its rows come back.
    assert_eq!(
        db.driver
            .count_rows("main", "orders", None, &policy(true, 10))
            .await
            .unwrap(),
        53
    );
}

#[tokio::test]
async fn staged_edits_apply_together_or_not_at_all() {
    let db = seeded(false).await;

    // A readonly policy refuses them before the transaction opens; an empty batch is done.
    let one = edit(
        "main",
        "users",
        "plan",
        vec![("id", DataValue::Int(2))],
        DataValue::String("enterprise".into()),
    );
    assert!(matches!(
        db.driver
            .apply_staged_edits(std::slice::from_ref(&one), &policy(true, 100))
            .await
            .unwrap_err(),
        QdxError::ReadOnlyViolation(_)
    ));
    assert_eq!(
        db.driver
            .apply_staged_edits(&[], &policy(false, 100))
            .await
            .unwrap(),
        MutationResult {
            affected_rows: 0,
            summary: "No staged edits to apply".into(),
        }
    );

    // Two edits on two tables, of two value kinds.
    let edits = [
        one,
        edit(
            "main",
            "orders",
            "total",
            vec![("id", DataValue::Int(11))],
            DataValue::Float(99.5),
        ),
    ];
    assert_eq!(
        db.driver
            .apply_staged_edits(&edits, &policy(false, 100))
            .await
            .unwrap(),
        MutationResult {
            affected_rows: 2,
            summary: "Applied 2 staged edit(s); 2 row(s) updated".into(),
        }
    );
    assert_eq!(
        rows(&db.driver, "SELECT plan FROM users WHERE id = 2").await,
        [["enterprise"]]
    );
    assert_eq!(
        rows(&db.driver, "SELECT total FROM orders WHERE id = 11").await,
        [["99.5"]]
    );

    // A composite key, and a NULL: the cell is set, not skipped.
    db.driver
        .execute_query(
            "CREATE TABLE parts (a INTEGER, b TEXT, v TEXT, PRIMARY KEY (a, b))",
            &policy(false, 10),
        )
        .await
        .unwrap();
    db.driver
        .execute_query(
            "INSERT INTO parts VALUES (1, 'x', 'old'), (1, 'y', 'old')",
            &policy(false, 10),
        )
        .await
        .unwrap();
    let null = edit(
        "main",
        "parts",
        "v",
        vec![
            ("a", DataValue::Int(1)),
            ("b", DataValue::String("x".into())),
        ],
        DataValue::Null,
    );
    db.driver
        .apply_staged_edits(&[null], &policy(false, 100))
        .await
        .unwrap();
    assert_eq!(
        rows(&db.driver, "SELECT v IS NULL FROM parts ORDER BY b").await,
        [["1"], ["0"]]
    );

    // A row that is gone updates nothing and is counted as such.
    let gone = edit(
        "main",
        "users",
        "plan",
        vec![("id", DataValue::Int(999))],
        DataValue::String("x".into()),
    );
    assert_eq!(
        db.driver
            .apply_staged_edits(&[gone], &policy(false, 100))
            .await
            .unwrap()
            .affected_rows,
        0
    );

    // A "key" that matches two rows is not one: the edit, and the one staged with it, are
    // rolled back.
    db.driver
        .execute_query(
            "CREATE TABLE dup (n INTEGER); INSERT INTO dup VALUES (1), (1)",
            &policy(false, 10),
        )
        .await
        .unwrap();
    let valid = edit(
        "main",
        "users",
        "plan",
        vec![("id", DataValue::Int(1))],
        DataValue::String("changed".into()),
    );
    let ambiguous = edit(
        "main",
        "dup",
        "n",
        vec![("n", DataValue::Int(1))],
        DataValue::Int(0),
    );
    let err = db
        .driver
        .apply_staged_edits(&[valid, ambiguous], &policy(false, 100))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("changed 2 rows"), "{err}");
    assert_eq!(
        rows(&db.driver, "SELECT plan FROM users WHERE id = 1").await,
        [["pro"]]
    );
    assert_eq!(
        rows(&db.driver, "SELECT count(*) FROM dup WHERE n = 0").await,
        [["0"]]
    );

    // Names are quoted, values bound: nothing in an edit can become SQL.
    db.driver
        .execute_query(
            r#"CREATE TABLE "od""d" (id INTEGER PRIMARY KEY, "v;--" TEXT)"#,
            &policy(false, 10),
        )
        .await
        .unwrap();
    db.driver
        .execute_query(
            r#"INSERT INTO "od""d" VALUES (1, 'old')"#,
            &policy(false, 10),
        )
        .await
        .unwrap();
    let hostile = edit(
        "main",
        "od\"d",
        "v;--",
        vec![("id", DataValue::Int(1))],
        DataValue::String("'); DROP TABLE users; --".into()),
    );
    db.driver
        .apply_staged_edits(&[hostile], &policy(false, 100))
        .await
        .unwrap();
    assert_eq!(
        rows(&db.driver, r#"SELECT "v;--" FROM "od""d""#).await,
        [["'); DROP TABLE users; --"]]
    );
    assert_eq!(
        rows(&db.driver, "SELECT count(*) FROM users").await,
        [["2"]]
    );

    // Edits qdx cannot make safely are refused before anything runs.
    for (bad, refused) in [
        (
            edit(
                "public",
                "users",
                "plan",
                vec![("id", DataValue::Int(1))],
                DataValue::Null,
            ),
            "only 'main'",
        ),
        (
            edit("main", "users", "plan", vec![], DataValue::Null),
            "no primary key",
        ),
    ] {
        let err = db
            .driver
            .apply_staged_edits(&[bad], &policy(false, 100))
            .await
            .unwrap_err();
        assert!(err.to_string().contains(refused), "{err}");
    }
}

#[tokio::test]
async fn write_batches_are_atomic_unless_they_manage_their_own_transactions() {
    let db = seeded(false).await;

    // A statement that fails takes the rest of its batch with it.
    let err = db
        .driver
        .execute_query(
            "INSERT INTO users (id, name) VALUES (3, 'Linus'); INSERT INTO users (id) VALUES (4)",
            &policy(false, 100),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("NOT NULL"), "{err}");
    assert_eq!(
        rows(&db.driver, "SELECT count(*) FROM users").await,
        [["2"]]
    );

    // With SQLITE_LIMIT_ATTACHED = 0 enforced on every connection, VACUUM is refused because
    // SQLite's VACUUM requires attaching a temporary rebuild database.
    let err = db
        .driver
        .execute_query("VACUUM", &policy(false, 100))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("too many attached databases"),
        "{err}"
    );

    // A script that opens and closes a transaction of its own is left to do so.
    let results = db
        .driver
        .execute_query(
            "BEGIN; INSERT INTO users (id, name) VALUES (3, 'Linus'); COMMIT;",
            &policy(false, 100),
        )
        .await
        .unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(
        rows(&db.driver, "SELECT count(*) FROM users").await,
        [["3"]]
    );

    // One that leaves its transaction open has it rolled back rather than held, and is told.
    let results = db
        .driver
        .execute_query(
            "BEGIN; INSERT INTO users (id, name) VALUES (4, 'Four');",
            &policy(false, 100),
        )
        .await
        .unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(
        results[1].warnings,
        ["The batch left a transaction open; it was rolled back"]
    );
    assert_eq!(
        rows(&db.driver, "SELECT count(*) FROM users").await,
        [["3"]]
    );

    // ATTACH DATABASE and VACUUM INTO are refused even under a writable policy.
    let other = File::new();
    let err = db
        .driver
        .execute_query(
            &format!(
                "ATTACH DATABASE '{}' AS other; SELECT count(*) FROM other.t",
                other.0.path().display()
            ),
            &policy(false, 100),
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("ATTACH") || err.to_string().contains("not permitted"),
        "{err}"
    );
    let err = db
        .driver
        .execute_query(
            &format!("VACUUM INTO '{}'", other.0.path().display()),
            &policy(false, 100),
        )
        .await
        .unwrap_err();
    // `VACUUM INTO` is refused (either by the policy check or by the SQL parser failing closed).
    assert!(
        matches!(err, QdxError::ReadOnlyViolation(_) | QdxError::Query(_)),
        "{err}"
    );
}

#[tokio::test]
async fn failed_statements_report_sqlite_words_and_leave_the_connection_usable() {
    let db = seeded(true).await;
    let err = db
        .driver
        .execute_query("SELECT * FROM missing", &policy(true, 10))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("no such table: missing"), "{err}");
    let err = db
        .driver
        .execute_query("SELECT FROM WHERE (", &policy(true, 10))
        .await
        .unwrap_err();
    assert!(matches!(err, QdxError::Query(_)), "{err}");
    assert!(
        db.driver
            .execute_query("   ", &policy(true, 10))
            .await
            .is_err()
    );

    // Two calls at once share the connection without stepping on each other.
    let (first, second) = tokio::join!(rows(&db.driver, "SELECT 1"), rows(&db.driver, "SELECT 2"));
    assert_eq!(
        (first, second),
        (vec![vec!["1".to_string()]], vec![vec!["2".to_string()]])
    );
}
