use bitflags::bitflags;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

bitflags! {
    /// Capabilities advertised by a [`crate::driver::DatabaseDriver`] implementation.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub struct DriverCapabilities: u32 {
        const SQL           = 0b0000_0001;
        const DOCUMENT      = 0b0000_0010;
        const EXPLAIN       = 0b0000_0100;
        const TRANSACTIONS  = 0b0000_1000;
        const SCHEMA_STRICT = 0b0001_0000;
        const FOREIGN_KEYS  = 0b0010_0000;
        const KEY_VALUE     = 0b0100_0000;
    }
}

/// Normalized cell value shared across SQL and Document drivers, CLI formatters,
/// MCP responses, and the GPUI data grid.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum DataValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Decimal(String),
    String(String),
    Bytes(Vec<u8>),
    Timestamp(String),
    Uuid(String),
    ObjectId(String),
    Json(Value),
}

impl DataValue {
    #[must_use]
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    #[must_use]
    pub fn is_numeric(&self) -> bool {
        matches!(self, Self::Int(_) | Self::Float(_) | Self::Decimal(_))
    }

    #[must_use]
    pub fn type_label(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Float(_) => "float",
            Self::Decimal(_) => "decimal",
            Self::String(_) => "string",
            Self::Bytes(_) => "bytes",
            Self::Timestamp(_) => "timestamp",
            Self::Uuid(_) => "uuid",
            Self::ObjectId(_) => "objectId",
            Self::Json(_) => "json",
        }
    }

    #[must_use]
    pub fn to_display_string(&self) -> String {
        match self {
            Self::Null => "NULL".to_string(),
            Self::Bool(v) => v.to_string(),
            Self::Int(v) => v.to_string(),
            Self::Float(v) => v.to_string(),
            Self::Decimal(v)
            | Self::String(v)
            | Self::Timestamp(v)
            | Self::Uuid(v)
            | Self::ObjectId(v) => v.clone(),
            Self::Bytes(bytes) => format!("<{} bytes>", bytes.len()),
            Self::Json(val) => serde_json::to_string(val).unwrap_or_else(|_| "{}".to_string()),
        }
    }

    #[must_use]
    pub fn to_json_value(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(v) => Value::Bool(*v),
            Self::Int(v) => Value::from(*v),
            Self::Float(v) => serde_json::Number::from_f64(*v)
                .map_or_else(|| Value::String(v.to_string()), Value::Number),
            Self::Decimal(v)
            | Self::String(v)
            | Self::Timestamp(v)
            | Self::Uuid(v)
            | Self::ObjectId(v) => Value::String(v.clone()),
            Self::Bytes(bytes) => Value::String(format!(
                "0x{}",
                bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
            )),
            Self::Json(val) => val.clone(),
        }
    }

    #[must_use]
    pub fn from_json_value(value: &Value) -> Self {
        match value {
            Value::Null => Self::Null,
            Value::Bool(v) => Self::Bool(*v),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Self::Int(i)
                } else if let Some(f) = n.as_f64() {
                    Self::Float(f)
                } else {
                    Self::Decimal(n.to_string())
                }
            }
            Value::String(s) => Self::String(s.clone()),
            Value::Array(_) | Value::Object(_) => Self::Json(value.clone()),
        }
    }
}

/// Metadata describing a result column.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnMeta {
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
    pub is_primary_key: bool,
}

/// Tabular result set (relational queries and projected document grids).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TabularResult {
    pub columns: Vec<ColumnMeta>,
    pub rows: Vec<Vec<DataValue>>,
    pub total_rows: Option<u64>,
    pub truncated: bool,
}

/// Document-oriented result set (MongoDB collections & aggregations).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocumentResult {
    pub documents: Vec<Value>,
    pub inferred_columns: Vec<ColumnMeta>,
    pub total_docs: Option<u64>,
    pub truncated: bool,
}

impl DocumentResult {
    /// Projects documents into a [`TabularResult`] using `inferred_columns` so the UI and CLI
    /// can render a consistent table view alongside raw JSON documents.
    #[must_use]
    pub fn to_tabular(&self) -> TabularResult {
        let rows = self
            .documents
            .iter()
            .map(|doc| match doc {
                Value::Object(map) => self
                    .inferred_columns
                    .iter()
                    .map(|col| {
                        map.get(&col.name)
                            .map_or(DataValue::Null, DataValue::from_json_value)
                    })
                    .collect(),
                other => vec![DataValue::from_json_value(other)],
            })
            .collect();

        let columns = if self.inferred_columns.is_empty() && !self.documents.is_empty() {
            vec![ColumnMeta {
                name: "value".into(),
                data_type: "json".into(),
                nullable: true,
                is_primary_key: false,
            }]
        } else {
            self.inferred_columns.clone()
        };

        TabularResult {
            columns,
            rows,
            total_rows: self.total_docs,
            truncated: self.truncated,
        }
    }
}

/// Result summary for write/DML/DDL statements when write mode is unlocked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationResult {
    pub affected_rows: u64,
    pub summary: String,
}

/// Payload variant of a [`QueryResult`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QueryResultKind {
    Tabular(TabularResult),
    Documents(DocumentResult),
    Mutation(MutationResult),
}

/// Unified query execution result returned by every driver.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueryResult {
    pub statement_index: usize,
    pub elapsed_ms: u64,
    pub result: QueryResultKind,
    pub warnings: Vec<String>,
}

impl QueryResult {
    /// Returns `(row_count, truncated)` without cloning rows or projecting documents.
    #[must_use]
    pub fn row_count_and_truncated(&self) -> Option<(usize, bool)> {
        match &self.result {
            QueryResultKind::Tabular(t) => Some((t.rows.len(), t.truncated)),
            QueryResultKind::Documents(d) => Some((d.documents.len(), d.truncated)),
            QueryResultKind::Mutation(_) => None,
        }
    }

    /// Returns the column metadata for tabular or projected document results without cloning rows.
    #[must_use]
    pub fn tabular_columns(&self) -> Option<Vec<ColumnMeta>> {
        match &self.result {
            QueryResultKind::Tabular(t) => Some(t.columns.clone()),
            QueryResultKind::Documents(d) => {
                if d.inferred_columns.is_empty() && !d.documents.is_empty() {
                    Some(vec![ColumnMeta {
                        name: "value".into(),
                        data_type: "json".into(),
                        nullable: true,
                        is_primary_key: false,
                    }])
                } else {
                    Some(d.inferred_columns.clone())
                }
            }
            QueryResultKind::Mutation(_) => None,
        }
    }

    /// Returns a tabular representation when the result is either `Tabular` or `Documents`.
    #[must_use]
    pub fn as_tabular(&self) -> Option<TabularResult> {
        match &self.result {
            QueryResultKind::Tabular(t) => Some(t.clone()),
            QueryResultKind::Documents(d) => Some(d.to_tabular()),
            QueryResultKind::Mutation(_) => None,
        }
    }

    /// Converts rows or documents into JSON objects suitable for JSON/JSONL/MCP output.
    #[must_use]
    pub fn to_json_records(&self) -> Vec<Value> {
        match &self.result {
            QueryResultKind::Tabular(t) => t
                .rows
                .iter()
                .map(|row| {
                    let mut map = Map::new();
                    for (ix, col) in t.columns.iter().enumerate() {
                        let val = row.get(ix).map_or(Value::Null, DataValue::to_json_value);
                        map.insert(col.name.clone(), val);
                    }
                    Value::Object(map)
                })
                .collect(),
            QueryResultKind::Documents(d) => d.documents.clone(),
            QueryResultKind::Mutation(m) => {
                vec![serde_json::json!({
                    "affected_rows": m.affected_rows,
                    "summary": m.summary,
                })]
            }
        }
    }
}

/// Kind of schema namespace (`public` in Postgres, database in MongoDB).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamespaceKind {
    Schema,
    Database,
}

/// Kind of container object inside a namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerKind {
    Table,
    View,
    MaterializedView,
    Collection,
    /// Keyspace prefix of a key-value store: every key that starts with `<name>:`,
    /// or `*` for the whole keyspace.
    KeyPrefix,
}

impl ContainerKind {
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Table => "table",
            Self::View => "view",
            Self::MaterializedView => "matview",
            Self::Collection => "collection",
            Self::KeyPrefix => "prefix",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerNode {
    pub name: String,
    pub kind: ContainerKind,
    pub estimated_rows: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamespaceNode {
    pub name: String,
    pub kind: NamespaceKind,
    pub containers: Vec<ContainerNode>,
}

/// Normalized database schema hierarchy used by sidebar tree, CLI, and MCP.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SchemaTree {
    pub namespaces: Vec<NamespaceNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldInfo {
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
    pub default_value: Option<String>,
    pub is_primary_key: bool,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignKeyInfo {
    pub name: String,
    pub column: String,
    pub referenced_schema: String,
    pub referenced_table: String,
    pub referenced_column: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexInfo {
    pub name: String,
    pub columns: Vec<String>,
    pub is_unique: bool,
    pub is_primary: bool,
    pub index_type: Option<String>,
}

/// Detailed structural inspection of a table, view, or collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectSchema {
    pub namespace: String,
    pub name: String,
    pub kind: ContainerKind,
    pub fields: Vec<FieldInfo>,
    pub primary_key: Vec<String>,
    pub foreign_keys: Vec<ForeignKeyInfo>,
    pub indexes: Vec<IndexInfo>,
    pub estimated_rows: Option<u64>,
    pub sampled_docs: Option<usize>,
}

/// Structured execution plan node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExplainNode {
    pub operation: String,
    pub relation: Option<String>,
    pub startup_cost: Option<f64>,
    pub total_cost: Option<f64>,
    pub estimated_rows: Option<u64>,
    pub actual_time_ms: Option<f64>,
    pub actual_rows: Option<u64>,
    pub detail: Option<String>,
    pub children: Vec<ExplainNode>,
}

/// Execution plan returned by `explain_query`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExplainPlan {
    pub root: ExplainNode,
    pub total_cost: Option<f64>,
    pub execution_time_ms: Option<f64>,
    pub raw_json: Value,
}

/// Parameters for browsing a table/collection without writing a full query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowseRequest {
    pub namespace: String,
    pub container: String,
    pub filter: Option<String>,
    pub order_by: Option<String>,
    pub limit: usize,
    pub offset: usize,
}

/// Result of testing a connection profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionHealth {
    pub driver_version: String,
    pub latency_ms: u64,
}

/// Estimated row/document count and storage sizes for a table or collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectStats {
    pub namespace: String,
    pub name: String,
    pub estimated_rows: Option<u64>,
    pub table_size_bytes: Option<u64>,
    pub index_size_bytes: Option<u64>,
    pub total_size_bytes: Option<u64>,
}

/// Foreign-key or document-reference join suggestion between two objects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinSuggestion {
    pub from_namespace: String,
    pub from_object: String,
    pub from_field: String,
    pub to_namespace: String,
    pub to_object: String,
    pub to_field: String,
    pub constraint_name: String,
    pub snippet: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn query_result_metadata_accessors_cover_all_variants() {
        let tabular = QueryResult {
            statement_index: 0,
            elapsed_ms: 5,
            result: QueryResultKind::Tabular(TabularResult {
                columns: vec![ColumnMeta {
                    name: "id".into(),
                    data_type: "int8".into(),
                    nullable: false,
                    is_primary_key: true,
                }],
                rows: vec![vec![DataValue::Int(1)], vec![DataValue::Int(2)]],
                total_rows: Some(10),
                truncated: true,
            }),
            warnings: Vec::new(),
        };
        assert_eq!(tabular.row_count_and_truncated(), Some((2, true)));
        assert_eq!(tabular.tabular_columns().map(|c| c.len()), Some(1),);

        let docs_with_cols = QueryResult {
            statement_index: 0,
            elapsed_ms: 3,
            result: QueryResultKind::Documents(DocumentResult {
                documents: vec![json!({"_id": 1})],
                inferred_columns: vec![ColumnMeta {
                    name: "_id".into(),
                    data_type: "int64".into(),
                    nullable: false,
                    is_primary_key: true,
                }],
                total_docs: Some(1),
                truncated: false,
            }),
            warnings: Vec::new(),
        };
        assert_eq!(docs_with_cols.row_count_and_truncated(), Some((1, false)));
        assert_eq!(docs_with_cols.tabular_columns().unwrap()[0].name, "_id");

        let docs_without_cols = QueryResult {
            statement_index: 0,
            elapsed_ms: 3,
            result: QueryResultKind::Documents(DocumentResult {
                documents: vec![json!(42)],
                inferred_columns: Vec::new(),
                total_docs: Some(1),
                truncated: false,
            }),
            warnings: Vec::new(),
        };
        assert_eq!(
            docs_without_cols.tabular_columns().unwrap()[0].name,
            "value"
        );

        let mutation = QueryResult {
            statement_index: 0,
            elapsed_ms: 2,
            result: QueryResultKind::Mutation(MutationResult {
                affected_rows: 3,
                summary: "Updated 3 rows".into(),
            }),
            warnings: Vec::new(),
        };
        assert_eq!(mutation.row_count_and_truncated(), None);
        assert_eq!(mutation.tabular_columns(), None);
    }
}
