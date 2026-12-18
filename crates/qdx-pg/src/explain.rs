use qdx_core::{ExplainNode, ExplainPlan, QdxError, Result};
use serde_json::Value;

pub fn parse_pg_explain(raw: &Value) -> Result<ExplainPlan> {
    let top = raw
        .as_array()
        .and_then(|arr| arr.first())
        .ok_or_else(|| QdxError::Query("unexpected PostgreSQL EXPLAIN JSON structure".into()))?;

    let plan_obj = top
        .get("Plan")
        .ok_or_else(|| QdxError::Query("missing 'Plan' key in PostgreSQL EXPLAIN JSON".into()))?;

    let root = parse_plan_node(plan_obj);
    let execution_time_ms = top.get("Execution Time").and_then(Value::as_f64);
    let total_cost = root.total_cost;

    Ok(ExplainPlan {
        root,
        total_cost,
        execution_time_ms,
        raw_json: raw.clone(),
    })
}

fn parse_plan_node(node: &Value) -> ExplainNode {
    let operation = node
        .get("Node Type")
        .and_then(Value::as_str)
        .unwrap_or("Unknown")
        .to_string();
    let relation = node
        .get("Relation Name")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let startup_cost = node.get("Startup Cost").and_then(Value::as_f64);
    let total_cost = node.get("Total Cost").and_then(Value::as_f64);
    let estimated_rows = node.get("Plan Rows").and_then(Value::as_u64);
    let actual_time_ms = node.get("Actual Total Time").and_then(Value::as_f64);
    let actual_rows = node.get("Actual Rows").and_then(Value::as_u64);

    let mut details = Vec::new();
    if let Some(cond) = node.get("Filter").and_then(Value::as_str) {
        details.push(format!("Filter: {cond}"));
    }
    if let Some(idx) = node.get("Index Name").and_then(Value::as_str) {
        details.push(format!("Index: {idx}"));
    }
    if let Some(cond) = node.get("Index Cond").and_then(Value::as_str) {
        details.push(format!("Cond: {cond}"));
    }
    if let Some(cond) = node.get("Hash Cond").and_then(Value::as_str) {
        details.push(format!("Hash Cond: {cond}"));
    }

    let children = node
        .get("Plans")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().map(parse_plan_node).collect())
        .unwrap_or_default();

    ExplainNode {
        operation,
        relation,
        startup_cost,
        total_cost,
        estimated_rows,
        actual_time_ms,
        actual_rows,
        detail: (!details.is_empty()).then(|| details.join(" · ")),
        children,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pg_explain_json_tree() {
        let sample = serde_json::json!([{
            "Plan": {
                "Node Type": "Index Scan",
                "Relation Name": "users",
                "Index Name": "users_pkey",
                "Startup Cost": 0.15,
                "Total Cost": 8.17,
                "Plan Rows": 1,
                "Actual Total Time": 0.042,
                "Actual Rows": 1
            },
            "Execution Time": 0.085
        }]);
        let plan = parse_pg_explain(&sample).unwrap();
        assert_eq!(plan.root.operation, "Index Scan");
        assert_eq!(plan.root.relation.as_deref(), Some("users"));
        assert_eq!(plan.execution_time_ms, Some(0.085));
    }
}
