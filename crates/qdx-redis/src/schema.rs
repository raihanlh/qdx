//! Server metadata: the health and version of a server, its databases, and the keyspace of
//! the connected database as qdx shows it in the schema tree.

use std::collections::BTreeSet;
use std::time::Instant;

use qdx_core::{
    ConnectionHealth, ContainerKind, FieldInfo, NamespaceKind, NamespaceNode, ObjectSchema,
    ObjectStats, QdxError, Result, SchemaTree,
};
use redis::Value;

use crate::RedisDriver;
use crate::keyspace::{self, ALL_KEYS};
use crate::scan;

/// Names of the four columns every keyspace browse and description carries. The inspector
/// only stages an edit when every column of a row is a field of the loaded schema, so the
/// browse grid and this schema must agree on them exactly.
const KEY_FIELDS: [(&str, &str, &str); 4] = [
    ("key", "string", "Redis key name"),
    (
        "type",
        "string",
        "Redis data type: string, hash, list, set, zset, stream, a module type, or none",
    ),
    (
        "ttl",
        "int64",
        "Seconds until the key expires; -1 = no expiry, -2 = the key no longer exists",
    ),
    (
        "value",
        "string",
        "Bounded preview of the value; composite types are shown as JSON",
    ),
];

/// `PING`s the server and reads its version. A Valkey server reports itself as such.
pub(crate) async fn health_check(driver: &RedisDriver) -> Result<ConnectionHealth> {
    let started = Instant::now();
    driver
        .within_metadata(async {
            let pong = matches!(
                driver.read(&redis::cmd("PING")).await?,
                Value::SimpleString(_)
            );
            if !pong {
                return Err(QdxError::Connection(
                    "Redis server did not answer PING".into(),
                ));
            }
            let info = match driver.read(redis::cmd("INFO").arg("server")).await? {
                Value::BulkString(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                _ => String::new(),
            };
            let driver_version = keyspace::server_version(&info).map_or_else(
                || "Redis".to_string(),
                |(kind, version)| format!("{kind} {version}"),
            );
            Ok(ConnectionHealth {
                driver_version,
                latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            })
        })
        .await
}

/// The databases of the server that hold keys, plus the connected one even when it is empty,
/// as bare indices (`"0"`, `"2"`).
pub(crate) async fn list_databases(driver: &RedisDriver) -> Result<Vec<String>> {
    driver
        .within_metadata(async {
            let mut databases: Vec<String> =
                match driver.read(redis::cmd("INFO").arg("keyspace")).await? {
                    Value::BulkString(bytes) => {
                        keyspace::parse_keyspace(&String::from_utf8_lossy(&bytes))
                            .into_iter()
                            .map(|index| index.to_string())
                            .collect()
                    }
                    _ => Vec::new(),
                };
            let connected = driver.db_label();
            if !databases.contains(&connected) {
                databases.push(connected);
            }
            databases.sort_by_key(|database| database.parse::<u64>().unwrap_or(u64::MAX));
            Ok(databases)
        })
        .await
}

/// Number of keys in the connected database, when the server reports one.
async fn db_size(driver: &RedisDriver) -> Result<Option<u64>> {
    match driver.read(&redis::cmd("DBSIZE")).await? {
        Value::Int(count) => Ok(u64::try_from(count).ok()),
        _ => Ok(None),
    }
}

/// Samples the keyspace and groups what it found into prefix containers. `SCAN` returns keys
/// in no particular order, so on a database with more than a few hundred keys the prefixes are
/// the ones a sample happened to hold, and their counts are the sample's, not the database's.
pub(crate) async fn introspect_schema(driver: &RedisDriver) -> Result<SchemaTree> {
    driver
        .within_metadata(async {
            let total = db_size(driver).await?;
            let mut keys: Vec<String> = Vec::new();
            scan::scan_keys(driver, ALL_KEYS, None, usize::MAX, |key| {
                // A key that is not UTF-8 cannot be named in a container, so it is not grouped.
                if let Ok(text) = String::from_utf8(key) {
                    keys.push(text);
                }
                keys.len() < keyspace::SCHEMA_SAMPLE_KEYS
            })
            .await?;
            let containers =
                keyspace::containers_from_sample(keys.iter().map(String::as_str), total);
            Ok(SchemaTree {
                namespaces: vec![NamespaceNode {
                    name: driver.db_label(),
                    kind: NamespaceKind::Database,
                    containers,
                }],
            })
        })
        .await
}

fn key_fields(observed_types: &BTreeSet<String>) -> Vec<FieldInfo> {
    KEY_FIELDS
        .iter()
        .enumerate()
        .map(|(position, (name, data_type, comment))| {
            let comment = if *name == "type" && !observed_types.is_empty() {
                format!(
                    "{comment}; observed here: {}",
                    observed_types
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            } else {
                (*comment).to_string()
            };
            FieldInfo {
                name: (*name).to_string(),
                data_type: (*data_type).to_string(),
                nullable: position != 0,
                default_value: None,
                is_primary_key: position == 0,
                comment: Some(comment),
            }
        })
        .collect()
}

/// Describes a container from a sample of its keys: the columns every key is shown with, the
/// key name as its primary key, and the Redis types the sample actually holds.
pub(crate) async fn describe_object(driver: &RedisDriver, name: &str) -> Result<ObjectSchema> {
    let container = container_of(name)?;
    driver
        .within_metadata(async {
            let mut keys: Vec<Vec<u8>> = Vec::new();
            scan::scan_keys(driver, container, None, usize::MAX, |key| {
                keys.push(key);
                keys.len() < keyspace::SAMPLE_KEYS
            })
            .await?;
            let rows = scan::describe_keys(driver, &keys).await?;
            // `*` is the whole database, whose size the server knows; a prefix would need a
            // full walk of the keyspace to count, which a description does not do.
            let estimated_rows = if container == ALL_KEYS {
                db_size(driver).await?
            } else {
                None
            };
            let observed_types: BTreeSet<String> = rows
                .iter()
                .filter(|row| row.kind != "none")
                .map(|row| row.kind.clone())
                .collect();
            Ok(ObjectSchema {
                namespace: driver.db_label(),
                name: container.to_string(),
                kind: ContainerKind::KeyPrefix,
                fields: key_fields(&observed_types),
                primary_key: vec!["key".to_string()],
                foreign_keys: Vec::new(),
                indexes: Vec::new(),
                estimated_rows,
                sampled_docs: Some(rows.len()),
            })
        })
        .await
}

fn container_of(name: &str) -> Result<&str> {
    let container = name.trim();
    if container.is_empty() {
        return Err(QdxError::Query(
            "a Redis container is a key prefix, or '*' for every key".into(),
        ));
    }
    Ok(container)
}

/// Sums `MEMORY USAGE` over the sampled keys. The command samples itself, so the figure is an
/// estimate for each key; on a server without the command it is `None`.
async fn sampled_memory(driver: &RedisDriver, keys: &[Vec<u8>]) -> Result<Option<u64>> {
    if keys.is_empty() {
        return Ok(None);
    }
    let mut pipeline = redis::pipe();
    for key in keys {
        pipeline.cmd("MEMORY").arg("USAGE").arg(key.as_slice());
    }
    let mut total = 0u64;
    let mut answered = false;
    for reply in driver.read_pipeline(&pipeline).await? {
        if let Value::Int(bytes) = reply
            && let Ok(bytes) = u64::try_from(bytes)
        {
            answered = true;
            total = total.saturating_add(bytes);
        }
    }
    Ok(answered.then_some(total))
}

/// Keys of a container, and the memory a sample of them occupies.
pub(crate) async fn object_stats(driver: &RedisDriver, name: &str) -> Result<ObjectStats> {
    let container = container_of(name)?;
    driver
        .within_metadata(async {
            // `*` is the whole database, whose size the server knows.
            let estimated_rows = if container == ALL_KEYS {
                db_size(driver).await?
            } else {
                let mut count = 0u64;
                scan::scan_keys(driver, container, None, usize::MAX, |_| {
                    count = count.saturating_add(1);
                    true
                })
                .await?;
                Some(count)
            };

            let mut keys: Vec<Vec<u8>> = Vec::new();
            scan::scan_keys(driver, container, None, usize::MAX, |key| {
                keys.push(key);
                keys.len() < keyspace::SAMPLE_KEYS
            })
            .await?;
            let table_size_bytes = sampled_memory(driver, &keys).await?;

            Ok(ObjectStats {
                namespace: driver.db_label(),
                name: container.to_string(),
                estimated_rows,
                table_size_bytes,
                // A keyspace has no indexes separate from its keys.
                index_size_bytes: None,
                total_size_bytes: table_size_bytes,
            })
        })
        .await
}
