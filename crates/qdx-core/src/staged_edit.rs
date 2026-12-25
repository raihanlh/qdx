use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::DataValue;

/// Locally staged cell-level edit accumulated before explicit user confirmation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StagedEdit {
    pub id: Uuid,
    pub namespace: String,
    pub container: String,
    pub primary_key: Vec<(String, DataValue)>,
    pub column: String,
    pub old_value: DataValue,
    pub new_value: DataValue,
}

/// Collection of locally staged inline edits, optionally bound to the connection they target.
///
/// `StagedEdit` itself carries no target on purpose; the batch records it so callers can verify
/// that staged edits are only ever applied against the profile/database they were created for.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct StagedEditBatch {
    pub edits: Vec<StagedEdit>,
    /// Profile the staged edits belong to; `None` until a target is set.
    #[serde(default)]
    pub profile_name: Option<String>,
    /// Database (override) the staged edits belong to; `None` means the profile default.
    #[serde(default)]
    pub database: Option<String>,
}

impl StagedEditBatch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Binds the batch to `profile_name` / `database`. Blank strings are stored as `None`.
    pub fn set_target(&mut self, profile_name: Option<String>, database: Option<String>) {
        self.profile_name = profile_name
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty());
        self.database = database
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty());
    }

    pub fn stage(&mut self, edit: StagedEdit) {
        if let Some(existing) = self.edits.iter_mut().find(|item| {
            item.namespace == edit.namespace
                && item.container == edit.container
                && item.primary_key == edit.primary_key
                && item.column == edit.column
        }) {
            existing.new_value = edit.new_value;
        } else {
            self.edits.push(edit);
        }
    }

    /// Discards every staged edit and forgets the target they were staged for.
    pub fn discard_all(&mut self) {
        self.edits.clear();
        self.profile_name = None;
        self.database = None;
    }

    pub fn remove(&mut self, id: Uuid) {
        self.edits.retain(|e| e.id != id);
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.edits.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.edits.is_empty()
    }

    /// Generates a human-readable SQL preview for relational drivers.
    #[must_use]
    pub fn preview_sql(&self) -> String {
        self.edits
            .iter()
            .map(|e| Self::render_sql(e, quote_ident, "\"", double_quote))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Generates the SQL preview the MySQL and MariaDB way: every name in backticks, an
    /// embedded backtick doubled, as their servers read an identifier.
    #[must_use]
    pub fn preview_mysql_sql(&self) -> String {
        self.edits
            .iter()
            .map(|e| Self::render_sql(e, quote_backtick_ident, "`", double_backtick))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// One edit as `UPDATE ... SET ... WHERE key = ...`, quoting each identifier with
    /// `quote` and wrapping the table name in `table_quote` (`"schema"."table"` for
    /// PostgreSQL and SQLite, `` `schema`.`table` `` for MySQL and MariaDB). Inside the
    /// table name an embedded quote is doubled by `escape`.
    fn render_sql(
        e: &StagedEdit,
        quote: fn(&str) -> String,
        table_quote: &str,
        escape: fn(&str) -> String,
    ) -> String {
        let where_clause = e
            .primary_key
            .iter()
            .map(|(k, v)| format!("{} = {}", quote(k), sql_literal(v)))
            .collect::<Vec<_>>()
            .join(" AND ");
        let table = format!(
            "{q}{ns}{q}.{q}{table}{q}",
            q = table_quote,
            ns = escape(&e.namespace),
            table = escape(&e.container)
        );
        format!(
            "UPDATE {table} SET {} = {} WHERE {};",
            quote(&e.column),
            sql_literal(&e.new_value),
            where_clause
        )
    }

    /// Generates a human-readable MongoDB command preview for document drivers.
    #[must_use]
    pub fn preview_mql(&self) -> String {
        self.edits
            .iter()
            .map(|e| {
                let mut filter = serde_json::Map::new();
                for (k, v) in &e.primary_key {
                    filter.insert(k.clone(), v.to_json_value());
                }
                let mut set_doc = serde_json::Map::new();
                set_doc.insert(e.column.clone(), e.new_value.to_json_value());
                let payload = serde_json::json!({
                    "updateOne": e.container,
                    "filter": filter,
                    "update": { "$set": set_doc }
                });
                serde_json::to_string_pretty(&payload).unwrap_or_default()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", double_quote(ident))
}

/// The identifier with every embedded `"` doubled, ready to be wrapped in `"`.
fn double_quote(ident: &str) -> String {
    ident.replace('"', "\"\"")
}

/// A name in backticks for MySQL and MariaDB, an embedded backtick doubled.
fn quote_backtick_ident(ident: &str) -> String {
    format!("`{}`", double_backtick(ident))
}

/// The identifier with every embedded backtick doubled, ready to be wrapped in `` ` ``.
fn double_backtick(ident: &str) -> String {
    ident.replace('`', "``")
}

fn sql_literal(val: &DataValue) -> String {
    match val {
        DataValue::Null => "NULL".to_string(),
        DataValue::Bool(b) => b.to_string(),
        DataValue::Int(i) => i.to_string(),
        DataValue::Float(f) => f.to_string(),
        DataValue::Decimal(d) => d.clone(),
        DataValue::String(s)
        | DataValue::Timestamp(s)
        | DataValue::Uuid(s)
        | DataValue::ObjectId(s) => {
            format!("'{}'", s.replace('\'', "''"))
        }
        DataValue::Bytes(_) | DataValue::Json(_) => {
            format!("'{}'", val.to_display_string().replace('\'', "''"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_coalesces_same_cell_and_renders_preview() {
        let mut batch = StagedEditBatch::new();
        batch.stage(StagedEdit {
            id: Uuid::new_v4(),
            namespace: "public".into(),
            container: "users".into(),
            primary_key: vec![("id".into(), DataValue::Int(7))],
            column: "plan".into(),
            old_value: DataValue::String("free".into()),
            new_value: DataValue::String("pro".into()),
        });
        batch.stage(StagedEdit {
            id: Uuid::new_v4(),
            namespace: "public".into(),
            container: "users".into(),
            primary_key: vec![("id".into(), DataValue::Int(7))],
            column: "plan".into(),
            old_value: DataValue::String("free".into()),
            new_value: DataValue::String("enterprise".into()),
        });

        assert_eq!(batch.len(), 1);
        let sql = batch.preview_sql();
        assert_eq!(
            sql,
            "UPDATE \"public\".\"users\" SET \"plan\" = 'enterprise' WHERE \"id\" = 7;"
        );
        // The MySQL and MariaDB preview says the same with backticks, doubling an embedded one.
        assert_eq!(
            batch.preview_mysql_sql(),
            "UPDATE `public`.`users` SET `plan` = 'enterprise' WHERE `id` = 7;"
        );
        let mut crafted = StagedEditBatch::new();
        crafted.stage(StagedEdit {
            namespace: "sch`ema".into(),
            container: "us\"ers".into(),
            primary_key: vec![("k`ey".into(), DataValue::String("it's".into()))],
            column: "pl`an".into(),
            old_value: DataValue::Null,
            new_value: DataValue::Null,
            ..batch.edits[0].clone()
        });
        assert_eq!(
            crafted.preview_mysql_sql(),
            "UPDATE `sch``ema`.`us\"ers` SET `pl``an` = NULL WHERE `k``ey` = 'it''s';"
        );
        assert_eq!(
            crafted.preview_sql(),
            "UPDATE \"sch`ema\".\"us\"\"ers\" SET \"pl`an\" = NULL WHERE \"k`ey\" = 'it''s';"
        );
    }

    #[test]
    fn batch_records_and_clears_its_target() {
        let mut batch = StagedEditBatch::new();
        assert_eq!(batch.profile_name, None);
        assert_eq!(batch.database, None);

        batch.set_target(Some("  prod-pg ".into()), Some("".into()));
        assert_eq!(batch.profile_name.as_deref(), Some("prod-pg"));
        assert_eq!(batch.database, None);

        batch.set_target(Some("prod-pg".into()), Some(" analytics ".into()));
        assert_eq!(batch.database.as_deref(), Some("analytics"));

        batch.stage(StagedEdit {
            id: Uuid::new_v4(),
            namespace: "public".into(),
            container: "users".into(),
            primary_key: vec![("id".into(), DataValue::Int(1))],
            column: "plan".into(),
            old_value: DataValue::String("free".into()),
            new_value: DataValue::String("pro".into()),
        });

        // Discarding every edit also forgets the target, so a later edit can never inherit it.
        batch.discard_all();
        assert!(batch.is_empty());
        assert_eq!(batch.profile_name, None);
        assert_eq!(batch.database, None);
    }

    #[test]
    fn batch_round_trips_targets_and_accepts_legacy_json() {
        let mut batch = StagedEditBatch::new();
        batch.set_target(Some("prod-pg".into()), Some("analytics".into()));
        let json = serde_json::to_string(&batch).unwrap();
        assert!(json.contains("\"profile_name\":\"prod-pg\""));
        assert!(json.contains("\"database\":\"analytics\""));
        let restored: StagedEditBatch = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, batch);

        // Batches persisted before the target fields existed still deserialize (as unbound).
        let legacy: StagedEditBatch = serde_json::from_str("{\"edits\":[]}").unwrap();
        assert!(legacy.is_empty());
        assert_eq!(legacy.profile_name, None);
        assert_eq!(legacy.database, None);
    }
}
