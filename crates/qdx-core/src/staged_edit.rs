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

/// Collection of locally staged inline edits.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct StagedEditBatch {
    pub edits: Vec<StagedEdit>,
}

impl StagedEditBatch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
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

    pub fn discard_all(&mut self) {
        self.edits.clear();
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
            .map(|e| {
                let where_clause = e
                    .primary_key
                    .iter()
                    .map(|(k, v)| format!("\"{}\" = {}", quote_ident(k), sql_literal(v)))
                    .collect::<Vec<_>>()
                    .join(" AND ");
                format!(
                    "UPDATE \"{}\".\"{}\" SET \"{}\" = {} WHERE {};",
                    quote_ident(&e.namespace),
                    quote_ident(&e.container),
                    quote_ident(&e.column),
                    sql_literal(&e.new_value),
                    where_clause
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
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
    ident.replace('"', "\"\"")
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
    }
}
