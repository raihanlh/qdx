//! Live tests of the driver against an ephemeral local `redis-server`: every operation of the
//! [`DatabaseDriver`] trait, the readonly policy, writes, staged edits, timeouts and logins.

#[macro_use]
mod common;
use common::*;
use serde_json::json;

#[tokio::test]
async fn health_check_reports_the_server_version() {
    let server = server!();
    let driver = server.connect(0).await;

    let health = driver.health_check().await.unwrap();
    assert!(
        health.driver_version.starts_with("Redis "),
        "{:?}",
        health.driver_version
    );
    assert_eq!(driver.kind(), DriverKind::Redis);
    assert_eq!(driver.capabilities(), DriverCapabilities::KEY_VALUE);
    assert_eq!(driver.db_label(), "0");
    assert!(!driver.show_all_databases());
    assert!(driver.suggest_joins(None, None).await.unwrap().is_empty());
}

#[tokio::test]
async fn list_databases_includes_the_connected_one_even_when_it_is_empty() {
    let server = server!();
    let db0 = server.connect(0).await;
    seed(&db0, "SET a 1\nSET b 2").await;
    seed(&server.connect(1).await, "SET c 3").await;

    // Only databases that hold keys are in `INFO keyspace`.
    assert_eq!(db0.list_databases().await.unwrap(), ["0", "1"]);
    // The connected database is offered even when it holds none, next to those that do.
    assert_eq!(
        server.connect(7).await.list_databases().await.unwrap(),
        ["0", "1", "7"]
    );
}

#[tokio::test]
async fn introspect_schema_groups_sampled_keys_by_prefix() {
    let server = server!();
    let driver = seeded_server(&server).await;

    let tree = driver.introspect_schema().await.unwrap();
    assert_eq!(tree.namespaces.len(), 1);
    let namespace = &tree.namespaces[0];
    assert_eq!(namespace.name, "0");
    assert_eq!(namespace.kind, NamespaceKind::Database);
    assert!(
        namespace
            .containers
            .iter()
            .all(|c| c.kind == ContainerKind::KeyPrefix)
    );
    let listed: Vec<(&str, Option<u64>)> = namespace
        .containers
        .iter()
        .map(|c| (c.name.as_str(), c.estimated_rows))
        .collect();
    // `*` comes first with the exact size of the database ...
    assert_eq!(listed[0], (ALL_KEYS, Some(15)));
    // ... followed by every prefix with the number of sampled keys it holds.
    for (prefix, sampled) in [
        ("str", 4),
        ("users", 2),
        ("hash", 2),
        ("list", 2),
        ("set", 1),
        ("zset", 1),
        ("stream", 1),
        ("counter", 1),
        ("users2", 1),
    ] {
        assert!(
            listed.contains(&(prefix, Some(sampled))),
            "{prefix} missing from {listed:?}"
        );
    }

    // The sample of an empty database yields no container at all.
    let empty = server.connect(3).await.introspect_schema().await.unwrap();
    assert!(empty.namespaces[0].containers.is_empty());
}

#[tokio::test]
async fn describe_object_reports_the_types_a_container_holds() {
    let server = server!();
    let driver = seeded_server(&server).await;

    let all = driver.describe_object("", ALL_KEYS).await.unwrap();
    assert_eq!(all.namespace, "0");
    assert_eq!(all.name, "*");
    assert_eq!(all.kind, ContainerKind::KeyPrefix);
    assert_eq!(all.primary_key, ["key"]);
    assert_eq!(all.estimated_rows, Some(15));
    assert_eq!(all.sampled_docs, Some(15));
    assert!(all.foreign_keys.is_empty() && all.indexes.is_empty());
    let fields: Vec<&str> = all.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(fields, ["key", "type", "ttl", "value"]);
    assert!(all.fields[0].is_primary_key && !all.fields[0].nullable);
    assert!(
        all.fields[3].nullable && !all.fields[3].is_primary_key,
        "only the key is not nullable"
    );
    let observed = all.fields[1].comment.as_deref().unwrap();
    assert!(
        observed.ends_with("observed here: hash, list, set, stream, string, zset"),
        "{observed}"
    );

    let strings = driver.describe_object("0", "str").await.unwrap();
    assert_eq!(strings.name, "str");
    assert_eq!(strings.sampled_docs, Some(4));
    // A prefix would need a full walk of the keyspace to count: not guessed at.
    assert_eq!(strings.estimated_rows, None);
    assert!(
        strings.fields[1]
            .comment
            .as_deref()
            .is_some_and(|c| c.ends_with("observed here: string")),
        "{:?}",
        strings.fields[1].comment
    );

    // Another database than the connection is bound to is refused ...
    assert!(matches!(
        driver.describe_object("1", ALL_KEYS).await.unwrap_err(),
        QdxError::Forbidden(_)
    ));
    // ... and so is no container at all.
    assert!(matches!(
        driver.describe_object("0", "  ").await.unwrap_err(),
        QdxError::Query(_)
    ));
}

#[tokio::test]
async fn browse_object_previews_every_native_type() {
    let server = server!();
    let driver = seeded_server(&server).await;

    let all = driver
        .browse_object(&browse("0", ALL_KEYS), &policy(true))
        .await
        .unwrap();
    // The whole database fits one page: the count is exact and nothing was cut.
    assert_eq!(all.row_count_and_truncated(), Some((15, false)));
    let columns: Vec<&str> = tabular(&all)
        .columns
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(columns, ["key", "type", "ttl", "value"]);
    assert!(tabular(&all).columns.iter().all(|c| c.nullable));

    let key = |name: &str| {
        let ix = texts(&all, "key").iter().position(|k| k == name).unwrap();
        (
            texts(&all, "type")[ix].clone(),
            values(&all, "ttl")[ix].clone(),
            values(&all, "value")[ix].clone(),
        )
    };

    // Every native type is recognised ...
    for (name, kind) in [
        ("str:plain", "string"),
        ("hash:small", "hash"),
        ("hash:big", "hash"),
        ("list:small", "list"),
        ("list:long", "list"),
        ("set:small", "set"),
        ("zset:small", "zset"),
        ("stream:small", "stream"),
    ] {
        assert_eq!(key(name).0, kind, "{name}");
    }

    // ... and shown with a bounded preview: whole when small, a labelled sample when not.
    assert_eq!(
        key("str:plain"),
        (
            "string".to_string(),
            DataValue::Int(-1),
            string("hello world")
        )
    );
    assert_eq!(key("str:binary").2, string("<3 bytes of binary data>"));
    let DataValue::String(long) = key("str:long").2 else {
        panic!("a long string is still a string")
    };
    assert!(long.starts_with(&"x".repeat(4096)));
    assert!(
        long.ends_with("…[truncated from 10000 bytes]"),
        "{long:.40}"
    );
    let ttl = match key("str:ttl").1 {
        DataValue::Int(seconds) => seconds,
        other => panic!("expected a number of seconds, got {other:?}"),
    };
    assert!((1..=600).contains(&ttl), "{ttl}");

    assert_eq!(
        key("hash:small").2,
        DataValue::Json(json!({ "name": "alice", "age": "30" }))
    );
    // A hash is read as one first page: whole when that page held every field, and a
    // labelled sample when it did not (how much one page holds is the server's call).
    let DataValue::Json(big) = key("hash:big").2 else {
        panic!("expected a hash")
    };
    let shown = if big["$qdxTruncated"].is_null() {
        big.as_object().unwrap().len()
    } else {
        assert_eq!(big["$qdxTruncated"], json!(true));
        assert_eq!(big["totalElements"], json!(150));
        big["sample"].as_object().unwrap().len()
    };
    assert!((1..=150).contains(&shown), "showed {shown} of 150 fields");

    assert_eq!(key("list:small").2, DataValue::Json(json!(["a", "b", "c"])));
    let DataValue::Json(sample) = key("list:long").2 else {
        panic!("expected a sample")
    };
    assert_eq!(sample["$qdxTruncated"], json!(true));
    assert_eq!(sample["totalElements"], json!(30));
    assert_eq!(
        sample["sample"],
        json!((0..20).map(|i| format!("item{i}")).collect::<Vec<_>>())
    );

    // Sets are unordered on the server; shown sorted.
    assert_eq!(key("set:small").2, DataValue::Json(json!(["x", "y", "z"])));
    assert_eq!(
        key("zset:small").2,
        DataValue::Json(json!({ "one": "1", "two": "2.5" }))
    );
    let DataValue::Json(stream) = key("stream:small").2 else {
        panic!("expected stream entries")
    };
    assert_eq!(stream.as_array().map(Vec::len), Some(1));
    assert_eq!(stream[0]["fields"], json!({ "field": "value" }));
    assert!(
        stream[0]["id"].as_str().is_some_and(|id| id.contains('-')),
        "{stream}"
    );
}

#[tokio::test]
async fn browse_object_honours_the_container_the_filter_and_pages() {
    let server = server!();
    let driver = seeded_server(&server).await;
    let readonly = policy(true);

    // A container holds the key of its own name and everything below it, but not a key that
    // merely starts with the same characters.
    let users = driver
        .browse_object(&browse("0", "users"), &readonly)
        .await
        .unwrap();
    assert_eq!(sorted(texts(&users, "key")), ["users:1", "users:2"]);
    assert_eq!(users.row_count_and_truncated(), Some((2, false)));
    assert_eq!(
        sorted(texts(
            &driver
                .browse_object(&browse("0", "str"), &readonly)
                .await
                .unwrap(),
            "key"
        )),
        ["str:binary", "str:long", "str:plain", "str:ttl"]
    );
    let counter = driver
        .browse_object(&browse("0", "counter"), &readonly)
        .await
        .unwrap();
    assert_eq!(texts(&counter, "key"), ["counter"]);
    assert_eq!(values(&counter, "value"), vec![string("5")]);

    // The caller's filter is the server-side pattern ...
    let with_filter = |filter: &str, container: &str| BrowseRequest {
        filter: Some(filter.into()),
        ..browse("0", container)
    };
    let filtered = driver
        .browse_object(&with_filter("str:l*", ALL_KEYS), &readonly)
        .await
        .unwrap();
    assert_eq!(texts(&filtered, "key"), ["str:long"]);
    // ... and the container still bounds which of its matches are kept.
    let narrowed = driver
        .browse_object(&with_filter("*:1", "users"), &readonly)
        .await
        .unwrap();
    assert_eq!(texts(&narrowed, "key"), ["users:1"]);

    // Pages follow the server's own listing order: they do not overlap, and together they
    // cover the database. A page that ends before the keyspace does knows the total.
    let page = |offset: usize| BrowseRequest {
        limit: 6,
        offset,
        ..browse("0", ALL_KEYS)
    };
    let first = driver.browse_object(&page(0), &readonly).await.unwrap();
    let middle = driver.browse_object(&page(6), &readonly).await.unwrap();
    let last = driver.browse_object(&page(12), &readonly).await.unwrap();
    assert_eq!(first.row_count_and_truncated(), Some((6, true)));
    assert_eq!(tabular(&first).total_rows, None);
    assert_eq!(middle.row_count_and_truncated(), Some((6, true)));
    assert_eq!(last.row_count_and_truncated(), Some((3, false)));
    assert_eq!(tabular(&last).total_rows, Some(15));
    let mut seen = Vec::new();
    for part in [&first, &middle, &last] {
        for key in texts(part, "key") {
            assert!(!seen.contains(&key), "{key} listed twice");
            seen.push(key);
        }
    }
    assert_eq!(seen.len(), 15);
    // A page past the end is empty rather than an error.
    let beyond = driver.browse_object(&page(1_000), &readonly).await.unwrap();
    assert_eq!(beyond.row_count_and_truncated(), Some((0, false)));
    assert_eq!(tabular(&beyond).total_rows, Some(15));

    // Browsing never writes, so it runs unchanged under a readonly policy; and any other
    // database than the connection is bound to is refused.
    assert!(matches!(
        driver
            .browse_object(&browse("1", ALL_KEYS), &readonly)
            .await
            .unwrap_err(),
        QdxError::Forbidden(_)
    ));
    assert!(matches!(
        driver
            .browse_object(&browse("0", " "), &readonly)
            .await
            .unwrap_err(),
        QdxError::Query(_)
    ));
}

#[tokio::test]
async fn count_rows_counts_the_whole_keyspace_by_dbsize_and_anything_else_by_scan() {
    let server = server!();
    let driver = seeded_server(&server).await;
    let readonly = policy(true);

    assert_eq!(
        driver
            .count_rows("0", ALL_KEYS, None, &readonly)
            .await
            .unwrap(),
        15
    );
    assert_eq!(
        driver
            .count_rows("", "users", None, &readonly)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        driver
            .count_rows("0", "str", None, &readonly)
            .await
            .unwrap(),
        4
    );
    assert_eq!(
        driver
            .count_rows("0", "counter", None, &readonly)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        driver
            .count_rows("0", "users", Some("*"), &readonly)
            .await
            .unwrap(),
        2
    );
    // The caller's filter is matched by the server, and bounded by the container.
    assert_eq!(
        driver
            .count_rows("0", ALL_KEYS, Some("str:l*"), &readonly)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        driver
            .count_rows("0", ALL_KEYS, Some("hash:*"), &readonly)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        driver
            .count_rows("0", "users", Some("*:2"), &readonly)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        driver
            .count_rows("0", "str", Some("hash:*"), &readonly)
            .await
            .unwrap(),
        0
    );

    assert!(matches!(
        driver
            .count_rows("1", ALL_KEYS, None, &readonly)
            .await
            .unwrap_err(),
        QdxError::Forbidden(_)
    ));
    assert!(driver.count_rows("0", "", None, &readonly).await.is_err());
}

#[tokio::test]
async fn object_stats_counts_keys_and_samples_their_memory() {
    let server = server!();
    let driver = seeded_server(&server).await;

    let all = driver.object_stats("0", ALL_KEYS).await.unwrap();
    assert_eq!((all.namespace.as_str(), all.name.as_str()), ("0", "*"));
    assert_eq!(all.estimated_rows, Some(15));
    // A keyspace has no indexes apart from its keys.
    assert_eq!(all.index_size_bytes, None);
    let Some(bytes) = all.table_size_bytes else {
        panic!("redis-server answers MEMORY USAGE")
    };
    assert!(bytes > 0, "sampled memory is {bytes}");
    assert_eq!(all.total_size_bytes, Some(bytes));

    // A prefix is counted by walking the keyspace, and sampled the same way.
    let users = driver.object_stats("0", "users").await.unwrap();
    assert_eq!(users.estimated_rows, Some(2));
    assert!(users.table_size_bytes.unwrap() < bytes);
    assert!(matches!(
        driver.object_stats("2", ALL_KEYS).await.unwrap_err(),
        QdxError::Forbidden(_)
    ));
}

#[tokio::test]
async fn execute_query_decodes_every_type_under_a_readonly_policy() {
    let server = server!();
    let driver = seeded_server(&server).await;

    // The query a new tab opens with.
    let results = query(&driver, "PING\nINFO server").await;
    assert_eq!(results.len(), 2);
    assert_eq!(
        (results[0].statement_index, results[1].statement_index),
        (0, 1)
    );
    assert_eq!(values(&results[0], "value"), vec![string("PONG")]);
    let version = texts(&results[1], "field")
        .iter()
        .position(|field| field == "redis_version")
        .expect("INFO server names its version");
    assert_eq!(texts(&results[1], "section")[version], "Server");
    assert!(!texts(&results[1], "value")[version].is_empty());

    // Strings and hashes, with comments, blank lines and Windows line endings in between.
    let results = query(
        &driver,
        concat!(
            "# strings\r\n",
            "GET str:plain\r\n",
            "GET missing\r\n",
            "MGET str:plain missing\r\n",
            "STRLEN str:long\r\n",
            "\r\n",
            "// hashes\n",
            "HGETALL hash:small\n",
            "HMGET hash:small name age missing\n",
            "HKEYS hash:small\n",
        ),
    )
    .await;
    assert_eq!(results.len(), 7);
    assert_eq!(values(&results[0], "value"), vec![string("hello world")]);
    assert_eq!(values(&results[1], "value"), vec![DataValue::Null]);
    // A `nil` is read as the key it belongs to.
    assert_eq!(texts(&results[2], "key"), ["str:plain", "missing"]);
    assert_eq!(
        values(&results[2], "value"),
        vec![string("hello world"), DataValue::Null]
    );
    assert_eq!(values(&results[3], "value"), vec![DataValue::Int(10_000)]);
    assert_eq!(sorted(texts(&results[4], "field")), ["age", "name"]);
    assert_eq!(texts(&results[5], "field"), ["name", "age", "missing"]);
    assert_eq!(
        values(&results[5], "value"),
        vec![string("alice"), string("30"), DataValue::Null]
    );
    assert_eq!(sorted(texts(&results[6], "value")), ["age", "name"]);

    // Lists, sets, sorted sets, streams, cursors and key metadata.
    let results = query(
        &driver,
        concat!(
            "LRANGE list:long 0 2\n",
            "SMEMBERS set:small\n",
            "ZRANGE zset:small 0 100 WITHSCORES\n",
            "ZRANGE zset:small 0 100\n",
            "XRANGE stream:small - + COUNT 100\n",
            "HSCAN hash:small 0 COUNT 100\n",
            "SCAN 0 MATCH users:* COUNT 100\n",
            "TYPE zset:small\n",
            "PTTL str:plain\n",
            "OBJECT ENCODING str:plain\n",
        ),
    )
    .await;
    assert_eq!(results.len(), 10);
    assert_eq!(texts(&results[0], "value"), ["item0", "item1", "item2"]);
    assert_eq!(sorted(texts(&results[1], "value")), ["x", "y", "z"]);
    assert_eq!(
        texts(&results[2], "member")
            .into_iter()
            .zip(texts(&results[2], "score"))
            .collect::<Vec<_>>(),
        [
            ("one".to_string(), "1".to_string()),
            ("two".to_string(), "2.5".to_string())
        ]
    );
    assert_eq!(sorted(texts(&results[3], "value")), ["one", "two"]);
    assert_eq!(tabular(&results[4]).columns[1].name, "fields");
    assert_eq!(
        values(&results[4], "fields"),
        vec![DataValue::Json(json!({ "field": "value" }))]
    );
    assert_eq!(sorted(texts(&results[5], "field")), ["age", "name"]);
    assert!(
        texts(&results[5], "cursor")
            .iter()
            .all(|cursor| cursor == "0")
    );
    assert_eq!(sorted(texts(&results[6], "key")), ["users:1", "users:2"]);
    assert_eq!(values(&results[7], "value"), vec![string("zset")]);
    assert_eq!(values(&results[8], "value"), vec![DataValue::Int(-1)]);
    assert!(!texts(&results[9], "value")[0].is_empty());

    for result in &results {
        assert!(result.warnings.is_empty(), "{:?}", result.warnings);
        assert!(!result.as_tabular().unwrap().truncated);
    }

    // Quoted arguments reach the server as the bytes they denote, and nothing else does: a
    // crafted value cannot end its argument and append a command of its own.
    let crafted = "line\nbreak \"q\" \\ xA";
    seed(
        &driver,
        &format!(
            "SET \"quoted:key\" {}\n",
            qdx_core::redis_quote_arg(crafted)
        ),
    )
    .await;
    assert_eq!(
        values(&query(&driver, "GET \"quoted:key\"").await[0], "value"),
        vec![string(crafted)]
    );
    seed(&driver, "SET \"quoted:key\" \"a\\tb\"\nDEL \"quoted:key\"").await;
    assert_eq!(
        query(&driver, "EXISTS \"quoted:key\"").await[0].result,
        QueryResultKind::Tabular(tabular(&query(&driver, "EXISTS x").await[0]).clone())
    );
}

#[tokio::test]
async fn execute_query_refuses_every_write_in_readonly_mode() {
    let server = server!();
    let driver = seeded_server(&server).await;
    let readonly = policy(true);

    for command in [
        "SET str:plain overwritten",
        "DEL str:plain",
        "KEYS *",
        "EVAL \"return 1\" 0",
        "FLUSHALL",
        "CONFIG GET maxmemory",
        "SELECT 1",
        "DEBUG SLEEP 0",
        "ACL WHOAMI",
        "SOMETHINGNEW",
        "INCR counter",
        "HSET hash:small name mallory",
    ] {
        let err = driver.execute_query(command, &readonly).await.unwrap_err();
        assert!(
            matches!(&err, QdxError::ReadOnlyViolation(_)),
            "{command}: {err}"
        );
    }
    // `KEYS` and `SELECT` say what to do instead.
    let keys = driver.execute_query("KEYS *", &readonly).await.unwrap_err();
    assert!(keys.to_string().contains("SCAN"), "{keys}");
    let select = driver
        .execute_query("SELECT 1", &readonly)
        .await
        .unwrap_err();
    assert!(select.to_string().contains("another database"), "{select}");

    // A read cannot smuggle a write in behind it: the whole batch is refused, so nothing ran.
    let err = driver
        .execute_query("GET str:plain\nDEL str:plain", &readonly)
        .await
        .unwrap_err();
    assert!(matches!(err, QdxError::ReadOnlyViolation(_)), "{err}");
    assert_eq!(
        values(&query(&driver, "GET str:plain").await[0], "value"),
        vec![string("hello world")]
    );
    assert_eq!(
        driver
            .count_rows("0", ALL_KEYS, None, &readonly)
            .await
            .unwrap(),
        15
    );

    // A batch may hold at most ten commands in readonly mode.
    assert!(matches!(
        driver
            .execute_query(&"PING\n".repeat(11), &readonly)
            .await
            .unwrap_err(),
        QdxError::ReadOnlyViolation(_)
    ));
    assert_eq!(query(&driver, &"PING\n".repeat(10)).await.len(), 10);

    // Text that does not parse, or that is empty, is refused as well.
    assert!(matches!(
        driver
            .execute_query("GET \"unterminated", &readonly)
            .await
            .unwrap_err(),
        QdxError::Query(_)
    ));
    assert!(
        driver
            .execute_query("  \n# only a comment", &readonly)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn execute_query_runs_writes_and_stops_at_the_first_refused_command() {
    let server = server!();
    let driver = seeded_server(&server).await;

    let results = seed(
        &driver,
        "SET g 1\nDEL g\nINCR counter\nHSET hash:small name carol\nRPUSH list:small d\nEXPIRE g 60",
    )
    .await;
    assert_eq!(mutation(&results[0]), (1, "SET: OK".to_string()));
    assert_eq!(mutation(&results[1]), (1, "Deleted 1 key(s)".to_string()));
    assert_eq!(values(&results[2], "value"), vec![DataValue::Int(6)]);
    assert_eq!(
        mutation(&results[3]),
        (0, "Hash field(s) set; 0 of them were new".to_string())
    );
    assert_eq!(mutation(&results[4]), (1, "RPUSH: 4".to_string()));
    assert_eq!(
        mutation(&results[5]),
        (0, "Applied to 0 key(s)".to_string())
    );

    // `KEYS` is refused under every policy so a query cannot walk the whole keyspace.
    let err = driver
        .execute_query("KEYS users:*", &policy(false))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("KEYS was refused"), "{err}");

    // A command the server refuses ends the batch; what ran before it has run.
    let err = driver
        .execute_query(
            "SET \"ran before\" 1\nINCR\nGET \"ran before\"",
            &policy(false),
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("wrong number of arguments for 'incr' command"),
        "{err}"
    );
    assert_eq!(
        values(&query(&driver, "GET \"ran before\"").await[0], "value"),
        vec![string("1")]
    );
    // A command against the wrong type is the server's own refusal.
    let err = driver
        .execute_query("LRANGE hash:small 0 10", &policy(false))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("WRONGTYPE"), "{err}");
    // A write the server refused is never reported as done.
    assert!(
        driver
            .execute_query("HSET str:plain f v", &policy(false))
            .await
            .is_err()
    );

    // Later commands still run on this connection's own database.
    assert_eq!(
        values(&query(&driver, "GET counter").await[0], "value"),
        vec![string("6")]
    );
}

/// Runs commands in write mode.
async fn query_writable(driver: &RedisDriver, commands: &str) -> Vec<QueryResult> {
    driver
        .execute_query(commands, &policy(false))
        .await
        .unwrap_or_else(|err| panic!("query failed: {err}"))
}

#[tokio::test]
async fn select_needs_the_profile_to_reach_other_databases() {
    let server = server!();
    seed(&server.connect(1).await, "SET only:in:one 1").await;
    let driver = seeded_server(&server).await;

    // Bound to its database: refused, and nothing else in the batch ran either.
    let err = driver
        .execute_query("SELECT 1\nGET only:in:one", &policy(false))
        .await
        .unwrap_err();
    assert!(matches!(err, QdxError::Forbidden(_)), "{err}");
    // The key is not on this connection's database: reading it there finds nothing.
    assert_eq!(
        values(
            &query_writable(&driver, "GET only:in:one").await[0],
            "value"
        ),
        vec![DataValue::Null]
    );

    // With the profile opted in, it runs, for the rest of that batch only ...
    let wide = server
        .connect_as(&server.profile(0, false, true), &server.uri("redis", 0))
        .await
        .unwrap();
    assert!(wide.show_all_databases());
    let results = query_writable(&wide, "SELECT 1\nGET only:in:one\nTYPE str:plain").await;
    assert_eq!(values(&results[1], "value"), vec![string("1")]);
    assert_eq!(values(&results[2], "value"), vec![string("none")]);
    // ... and the very next command is back on the profile's own database.
    let back = query_writable(&wide, "TYPE str:plain\nGET only:in:one").await;
    assert_eq!(values(&back[0], "value"), vec![string("string")]);
    assert_eq!(values(&back[1], "value"), vec![DataValue::Null]);

    // A connection opened on database 1 sees that database and nothing else ...
    let on_one = server.connect(1).await;
    assert_eq!(on_one.db_label(), "1");
    assert_eq!(
        on_one.introspect_schema().await.unwrap().namespaces[0].name,
        "1"
    );
    assert_eq!(
        sorted(texts(
            &on_one
                .browse_object(&browse("1", ALL_KEYS), &policy(true))
                .await
                .unwrap(),
            "key"
        )),
        ["only:in:one"]
    );
    // ... and naming another database is refused rather than answered from the wrong one.
    assert!(matches!(
        on_one
            .browse_object(&browse("0", ALL_KEYS), &policy(true))
            .await
            .unwrap_err(),
        QdxError::Forbidden(_)
    ));
}

#[tokio::test]
async fn apply_staged_edits_sets_string_keys_and_refuses_anything_else() {
    let server = server!();
    let driver = seeded_server(&server).await;
    let writable = policy(false);

    // Readonly: refused before anything is sent. Nothing to apply: nothing happens.
    let err = driver
        .apply_staged_edits(
            &[staged("str", "str:plain", "value", string("new"))],
            &policy(true),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, QdxError::ReadOnlyViolation(_)), "{err}");
    assert_eq!(
        driver
            .apply_staged_edits(&[], &writable)
            .await
            .unwrap()
            .affected_rows,
        0
    );
    assert_eq!(
        values(&query(&driver, "GET str:plain").await[0], "value"),
        vec![string("hello world")]
    );

    // A string key is set through its value, whatever the text, and keeps its time to live.
    let applied = driver
        .apply_staged_edits(
            &[
                staged(
                    "str",
                    "str:plain",
                    "value",
                    string("it's \"updated\"\nline two"),
                ),
                staged("str", "str:ttl", "value", DataValue::Int(42)),
            ],
            &writable,
        )
        .await
        .unwrap();
    assert_eq!(applied.affected_rows, 2);
    assert_eq!(
        values(&query(&driver, "MGET str:plain str:ttl").await[0], "value"),
        vec![string("it's \"updated\"\nline two"), string("42")]
    );
    let ttl = values(
        &driver
            .browse_object(&browse("0", "str:ttl"), &policy(true))
            .await
            .unwrap(),
        "ttl",
    );
    assert!(
        matches!(ttl[0], DataValue::Int(seconds) if (1..=600).contains(&seconds)),
        "{ttl:?}"
    );

    // A key that holds something else is left alone, whatever the edit says.
    let err = driver
        .apply_staged_edits(
            &[staged("hash", "hash:small", "value", string("clobbered"))],
            &writable,
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("no longer holds a string"),
        "{err}"
    );
    assert_eq!(
        values(&query(&driver, "HGET hash:small name").await[0], "value"),
        vec![string("alice")]
    );
    // A key that is gone is left gone.
    assert!(
        driver
            .apply_staged_edits(&[staged("*", "gone:key", "value", string("x"))], &writable)
            .await
            .is_err()
    );

    // Any unsupported shape refuses the whole batch before the first write.
    let edits = vec![
        staged("str", "str:plain", "value", string("never applied")),
        staged("hash", "hash:small", "type", string("string")),
        StagedEdit {
            primary_key: vec![("id".into(), DataValue::Int(1))],
            ..staged("str", "str:plain", "value", string("x"))
        },
        StagedEdit {
            namespace: "1".into(),
            ..staged("str", "str:plain", "value", string("x"))
        },
    ];
    for bad in &edits[1..] {
        assert!(
            driver
                .apply_staged_edits(std::slice::from_ref(bad), &writable)
                .await
                .is_err()
        );
    }
    assert!(driver.apply_staged_edits(&edits, &writable).await.is_err());
    assert_eq!(
        values(&query(&driver, "GET str:plain").await[0], "value"),
        vec![string("it's \"updated\"\nline two")]
    );
    assert_eq!(
        values(&query(&driver, "GET users:1").await[0], "value"),
        vec![string("ann")]
    );
}

#[tokio::test]
async fn explain_is_unsupported() {
    let server = server!();
    let driver = server.connect(0).await;
    for analyze in [false, true] {
        let err = driver
            .explain_query("GET k", analyze, &policy(true))
            .await
            .unwrap_err();
        assert!(matches!(err, QdxError::UnsupportedCapability(_)), "{err}");
        assert!(err.to_string().contains("EXPLAIN"), "{err}");
    }
    assert_eq!(driver.capabilities(), DriverCapabilities::KEY_VALUE);
}

#[tokio::test]
async fn a_timed_out_command_discards_the_connection_instead_of_stalling_the_next() {
    let server = server!();
    let driver = server.connect(0).await;
    seed(&driver, "SET k before").await;
    let short = ExecutionPolicy {
        readonly: false,
        max_rows: 10,
        timeout_ms: 200,
    };

    // A command that blocks this one connection until a key appears that never does.
    let started = Instant::now();
    let err = driver
        .execute_query("BLPOP qdx:missing 0", &short)
        .await
        .unwrap_err();
    assert!(matches!(err, QdxError::Timeout(200)), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the timeout did not cut it short"
    );

    // Had the connection been kept, this would queue behind the blocked command for the whole
    // five seconds of its own policy and fail as well: it answers at once instead.
    let started = Instant::now();
    let next = driver
        .execute_query("PING\nGET k", &policy(false))
        .await
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "queued behind the stalled command"
    );
    assert_eq!(values(&next[0], "value"), vec![string("PONG")]);
    assert_eq!(values(&next[1], "value"), vec![string("before")]);

    // Every command of a batch shares one deadline. Each of these blocking reads gives up
    // on its own after 90 ms, so each fits the 200 ms timeout alone; only the batch running
    // out of time can make the third one time out.
    let err = driver
        .execute_query(
            "BLPOP qdx:missing 0.09\nBLPOP qdx:missing 0.09\nBLPOP qdx:missing 0.09",
            &short,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, QdxError::Timeout(200)), "{err}");
    // ... and the connection is usable again afterwards.
    assert_eq!(
        values(&query(&driver, "PING").await[0], "value"),
        vec![string("PONG")]
    );

    // A listing that runs out of time fails the same way instead of hanging.
    let err = driver.browse_object(&browse("0", ALL_KEYS), &short).await;
    assert!(
        err.is_ok() || matches!(err, Err(QdxError::Timeout(200))),
        "{err:?}"
    );
}

#[tokio::test]
async fn listings_never_need_the_keys_command() {
    let server = server!();
    let driver = seeded_server(&server).await;
    // A login that may read anything at all, except `KEYS`.
    if driver
        .execute_query(
            "ACL SETUSER nokeys on >nokeys-pw ~* +@read +ping +info -keys",
            &policy(false),
        )
        .await
        .is_err()
    {
        eprintln!("skipping: this server has no ACL support");
        return;
    }
    let limited = server
        .connect_as(
            &server.profile(0, true, false),
            &format!(
                "redis://nokeys:nokeys-pw@127.0.0.1:{}/0",
                server.addr.port()
            ),
        )
        .await
        .unwrap();

    // The client refuses `KEYS` under every policy (before hitting the server) ...
    let err = limited
        .execute_query("KEYS *", &policy(false))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("KEYS was refused"), "{err}");
    // ... as it refuses a write.
    let err = limited
        .execute_query("SET x 1", &policy(false))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("NOPERM"), "{err}");

    // And every listing of the driver works without the command.
    let tree = limited.introspect_schema().await.unwrap();
    assert_eq!(tree.namespaces[0].containers[0].name, ALL_KEYS);
    assert!(
        tree.namespaces[0]
            .containers
            .iter()
            .any(|c| c.name == "users")
    );
    assert_eq!(
        limited
            .count_rows("0", "users", None, &policy(true))
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        limited
            .browse_object(&browse("0", ALL_KEYS), &policy(true))
            .await
            .unwrap()
            .row_count_and_truncated(),
        Some((15, false))
    );
    assert_eq!(
        limited
            .describe_object("0", "str")
            .await
            .unwrap()
            .sampled_docs,
        Some(4)
    );
    assert_eq!(limited.list_databases().await.unwrap(), ["0"]);
    limited.health_check().await.unwrap();
    let stats = limited.object_stats("0", "users").await.unwrap();
    assert_eq!(stats.estimated_rows, Some(2));
    assert!(stats.table_size_bytes.unwrap() > 0);
}

#[tokio::test]
async fn tls_modes_are_enforced_over_what_the_uri_says() {
    let server = server!();
    let mut profile = server.profile(0, false, false);

    // `Disable` with a URI that asks for TLS: refused rather than quietly downgraded.
    let err = server
        .connect_as(&profile, &server.uri("rediss", 0))
        .await
        .err()
        .unwrap();
    assert!(matches!(err, QdxError::InvalidUri(_)), "{err}");

    // `Require` and `VerifyFull` encrypt whatever the URI says, so neither can talk to this
    // plaintext server, and the failure names neither the password nor the address.
    async fn attempt(
        server: &RedisServer,
        profile: &ConnectionProfile,
        mode: TlsMode,
    ) -> (QdxError, Duration) {
        let mut profile = profile.clone();
        profile.tls_mode = mode;
        let driver = server
            .connect_as(&profile, &server.uri("redis", 0))
            .await
            .unwrap();
        let started = Instant::now();
        let err = driver.health_check().await.unwrap_err();
        (err, started.elapsed())
    }
    let (require, verify_full) = tokio::join!(
        attempt(&server, &profile, TlsMode::Require),
        attempt(&server, &profile, TlsMode::VerifyFull)
    );
    for (err, took) in [require, verify_full] {
        let shown = err.to_string();
        assert!(matches!(err, QdxError::Connection(_)), "{shown}");
        assert!(!shown.contains(PASSWORD), "{shown}");
        assert!(!shown.contains("127.0.0.1"), "{shown}");
        // It gives up at the connect timeout rather than waiting on the handshake forever.
        assert!(took < Duration::from_secs(20), "{took:?}");
    }

    // `Prefer` keeps what the URI says, which is plaintext here.
    profile.tls_mode = TlsMode::Prefer;
    let prefer = server
        .connect_as(&profile, &server.uri("redis", 0))
        .await
        .unwrap();
    prefer.health_check().await.unwrap();
}

#[tokio::test]
async fn a_refused_login_is_reported_without_the_password() {
    let server = server!();
    let profile = server.profile(0, false, false);
    let wrong = format!("redis://:wrong-pw@127.0.0.1:{}/0", server.addr.port());

    let driver = server.connect_as(&profile, &wrong).await.unwrap();
    let err = driver.health_check().await.unwrap_err();
    assert!(matches!(err, QdxError::Connection(_)), "{err}");
    assert!(err.to_string().contains("authentication failed"), "{err}");
    assert!(!err.to_string().contains("wrong-pw"), "{err}");

    // The factory builds the same driver, and fails the same way.
    let built = RedisDriverFactory::new()
        .connect(&profile, &SecretString::new(wrong))
        .await
        .unwrap();
    let shown = built.health_check().await.unwrap_err().to_string();
    assert!(!shown.contains("wrong-pw"), "{shown}");

    // A percent-encoded password is decoded exactly once, to the real one.
    let encoded = format!("redis://:s3cr3t%2Dpw@127.0.0.1:{}/0", server.addr.port());
    server
        .connect_as(&profile, &encoded)
        .await
        .unwrap()
        .health_check()
        .await
        .unwrap();
}

#[tokio::test]
async fn the_database_index_of_the_uri_selects_the_keyspace() {
    let server = server!();
    seed(&server.connect(0).await, "SET here 1").await;

    let on_five = server.connect(5).await;
    assert_eq!(on_five.db_label(), "5");
    assert_eq!(
        values(&query(&on_five, "GET here").await[0], "value"),
        vec![DataValue::Null]
    );
    assert_eq!(on_five.list_databases().await.unwrap(), ["0", "5"]);
    assert_eq!(
        on_five.introspect_schema().await.unwrap().namespaces[0].name,
        "5"
    );

    assert_eq!(
        qdx_redis::parse_redis_uri(&server.uri("redis", 5))
            .unwrap()
            .db,
        5
    );
    assert_eq!(
        qdx_redis::parse_redis_uri(&server.uri("valkey", 0))
            .unwrap()
            .db,
        0
    );
    // Anything but an index is refused as a database.
    let named = format!("redis://:{PASSWORD}@127.0.0.1:{}/five", server.addr.port());
    assert!(qdx_redis::parse_redis_uri(&named).is_err());
}
