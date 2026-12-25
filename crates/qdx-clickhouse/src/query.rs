//! The calls that run caller-supplied SQL: ad-hoc statement batches, the browse and count
//! queries, and query plans.

use std::time::{Duration, Instant};

use qdx_core::{
    BrowseRequest, DataValue, DriverKind, ExecutionPolicy, ExplainNode, ExplainPlan,
    MutationResult, QdxError, QueryResult, QueryResultKind, Result,
    build_sql_browse_query_for_driver, normalize_sql_where_clause,
    validate_sql_statements_for_driver,
};
use serde_json::{Value, json};

use crate::client::{Decoded, Endpoint, MAX_CATALOG_ROWS, Request, decode};

/// Most plan lines an `EXPLAIN` may list before the server stops at the cap.
const MAX_PLAN_ROWS: usize = MAX_CATALOG_ROWS;

/// Runs a caller's statement batch. Nothing but the statements the policy hands back run,
/// each exactly as rendered, one request per statement.
pub(crate) async fn execute_query(
    endpoint: &Endpoint,
    sql: &str,
    policy: &ExecutionPolicy,
    profile_readonly: bool,
    database: &str,
) -> Result<Vec<QueryResult>> {
    let may_write = allows_writes(policy, profile_readonly)?;
    // Validated before anything is sent, so a rejected batch never reaches the server. A
    // readonly profile is held to the readonly rules whatever policy the caller carries.
    let statements = validate_sql_statements_for_driver(
        DriverKind::ClickHouse,
        sql,
        &ExecutionPolicy {
            readonly: !may_write,
            ..*policy
        },
    )?;
    // One wall-clock deadline for the whole batch: a statement gets what the earlier ones left.
    let deadline = Instant::now() + Duration::from_millis(policy.timeout_ms);
    let mut results = Vec::with_capacity(statements.len());
    for (index, sql) in statements.iter().enumerate() {
        let start = Instant::now();
        let left = deadline.saturating_duration_since(start);
        if left.is_zero() {
            return Err(QdxError::Timeout(policy.timeout_ms));
        }
        // Rounded up: a statement never gets less time than what is left of the deadline.
        let timeout_ms = u64::try_from(left.as_micros())
            .unwrap_or(u64::MAX)
            .div_ceil(1_000)
            .max(1);
        let request = Request::new(sql, database, timeout_ms, policy.max_rows);
        let request = if may_write {
            request
        } else {
            request.readonly()
        };
        let reply = endpoint.send(&request).await?;
        let (result, warnings) = outcome(&reply.body, policy.max_rows, reply.written_rows)?;
        results.push(QueryResult {
            statement_index: index,
            elapsed_ms: elapsed_ms(start),
            result,
            warnings,
        });
    }
    Ok(results)
}

/// What the server answered to one statement: a result set when it sent one, and otherwise a
/// statement that changed something, counted by the rows it reports having written.
fn outcome(
    body: &[u8],
    max_rows: usize,
    written_rows: Option<u64>,
) -> Result<(QueryResultKind, Vec<String>)> {
    match decode(body, max_rows)? {
        Some(decoded) => {
            let (tabular, warnings) = decoded.into_result(max_rows);
            Ok((QueryResultKind::Tabular(tabular), warnings))
        }
        None => {
            let affected_rows = written_rows.unwrap_or(0);
            let summary = if written_rows.is_some() {
                format!("{affected_rows} row(s) written")
            } else {
                "Statement completed".to_string()
            };
            Ok((
                QueryResultKind::Mutation(MutationResult {
                    affected_rows,
                    summary,
                }),
                Vec::new(),
            ))
        }
    }
}

/// Counts the rows of `namespace.name`, narrowed by `filter`. The filter is spliced into the
/// statement and the whole statement is validated under a readonly policy, whatever policy
/// the caller carries: a count never needs to change anything.
pub(crate) async fn count_rows(
    endpoint: &Endpoint,
    namespace: &str,
    name: &str,
    filter: Option<&str>,
    policy: &ExecutionPolicy,
) -> Result<u64> {
    let mut sql = format!(
        "SELECT count(*) FROM {}.{}",
        quote_ident(namespace),
        quote_ident(name)
    );
    if let Some(predicate) = filter
        .map(normalize_sql_where_clause)
        .filter(|predicate| !predicate.is_empty())
    {
        sql.push_str(" WHERE ");
        sql.push_str(predicate);
    }
    let statements = validate_sql_statements_for_driver(
        DriverKind::ClickHouse,
        &sql,
        &ExecutionPolicy {
            readonly: true,
            ..*policy
        },
    )?;
    let [statement] = statements.as_slice() else {
        return Err(QdxError::Query(format!(
            "row count must stay a single statement, got {}",
            statements.len()
        )));
    };
    let reply = endpoint
        .send(&Request::new(statement, namespace, policy.timeout_ms, 1).readonly())
        .await?;
    let decoded = result_set(&reply.body, 1, "a row count")?;
    match decoded.rows.first().and_then(|row| row.first()) {
        Some(DataValue::Int(count)) => Ok(u64::try_from(*count).unwrap_or(0)),
        Some(DataValue::Decimal(count)) => Ok(count.parse().unwrap_or(0)),
        Some(DataValue::Float(count)) => Ok(count.max(0.0) as u64),
        _ => Err(QdxError::Query(
            "the row count came back in a form qdx cannot read".into(),
        )),
    }
}

/// Browses one object with the query the policy builds and verifies.
pub(crate) async fn browse_object(
    endpoint: &Endpoint,
    request: &BrowseRequest,
    policy: &ExecutionPolicy,
) -> Result<QueryResult> {
    let built = build_sql_browse_query_for_driver(DriverKind::ClickHouse, request, policy)?;
    let limit = request.limit.min(policy.max_rows);
    let start = Instant::now();
    // One row more than the limit is asked for: finding it proves the object has more rows.
    let fetch = limit.saturating_add(1);
    let sent = Request::new(&built.sql, &request.namespace, policy.timeout_ms, fetch).readonly();
    let reply = endpoint.send(&sent).await?;
    let decoded = result_set(&reply.body, fetch, "a browse result")?;
    let (tabular, warnings) = decoded.into_browse_result(limit);
    Ok(QueryResult {
        statement_index: 0,
        elapsed_ms: elapsed_ms(start),
        result: QueryResultKind::Tabular(tabular),
        warnings,
    })
}

/// Plans a statement with `EXPLAIN json = 1`, which ClickHouse answers with a JSON plan
/// spread over its rows; a server too old to know that setting gets a plain `EXPLAIN`.
pub(crate) async fn explain_query(
    endpoint: &Endpoint,
    sql: &str,
    analyze: bool,
    policy: &ExecutionPolicy,
    database: &str,
) -> Result<ExplainPlan> {
    // `EXPLAIN ANALYZE` runs the statement it explains, and both forms run under the readonly
    // guards, so the statement must be a read whatever policy the caller carries.
    let statements = validate_sql_statements_for_driver(
        DriverKind::ClickHouse,
        sql,
        &ExecutionPolicy {
            readonly: true,
            ..*policy
        },
    )?;
    let Some(target) = statements.first() else {
        return Err(QdxError::Query("nothing to explain".into()));
    };
    let prefix = if analyze {
        "EXPLAIN ANALYZE"
    } else {
        "EXPLAIN"
    };
    let plan = |sql: String| async move {
        let request = Request::new(&sql, database, policy.timeout_ms, MAX_PLAN_ROWS).readonly();
        let reply = endpoint.send(&request).await?;
        plan_lines(&reply.body)
    };
    let json_sql = format!("{prefix} json = 1 {target}");
    let lines = match plan(json_sql).await {
        Ok(lines) => lines,
        Err(err) if names_json(&err) => plan(format!("{prefix} {target}")).await?,
        Err(err) => return Err(err),
    };
    Ok(plan_from(&lines))
}

/// Whether an error says the server did not understand `json = 1`: it names the setting.
fn names_json(err: &QdxError) -> bool {
    err.to_string().to_ascii_lowercase().contains("json")
}

/// The lines of a plan: the first column of each row of an `EXPLAIN` response.
fn plan_lines(body: &[u8]) -> Result<Vec<String>> {
    let decoded = result_set(body, MAX_PLAN_ROWS, "a query plan")?;
    Ok(decoded
        .rows
        .iter()
        .filter_map(|row| row.first())
        .map(DataValue::to_display_string)
        .collect())
}

/// Whether a call may change the database: only when both the policy and the profile say so.
fn allows_writes(policy: &ExecutionPolicy, profile_readonly: bool) -> Result<bool> {
    if policy.readonly {
        return Ok(false);
    }
    if profile_readonly {
        return Err(QdxError::ReadOnlyViolation(
            "cannot run a write on a readonly connection profile".into(),
        ));
    }
    Ok(true)
}

/// Decodes a body that has to hold a result set.
fn result_set(body: &[u8], max_rows: usize, what: &str) -> Result<Decoded> {
    decode(body, max_rows)?.ok_or_else(|| {
        QdxError::Query(format!(
            "ClickHouse sent no {what}: a statement that returns rows came back without a result \
             set"
        ))
    })
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Quotes an SQL identifier with double quotes, doubling any embedded quote.
fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

/// The plan in the lines of an `EXPLAIN` response: a JSON plan when the server sent
/// `EXPLAIN json = 1`, otherwise the indented outline of a plain `EXPLAIN`.
fn plan_from(lines: &[String]) -> ExplainPlan {
    let text = lines.join("\n");
    match serde_json::from_str::<Value>(&text) {
        Ok(plan @ Value::Object(_)) => json_plan(&plan),
        _ => text_plan(lines),
    }
}

/// The tree of an `EXPLAIN json = 1` response: `query_plan` is the root step, `Plans` its
/// children, `Node Type` the step's name, `Table Name` the table it reads, and the rest its
/// description.
fn json_plan(plan: &Value) -> ExplainPlan {
    let root = plan.get("query_plan").unwrap_or(plan);
    ExplainPlan {
        root: json_node(root),
        total_cost: None,
        execution_time_ms: None,
        raw_json: plan.clone(),
    }
}

fn json_node(node: &Value) -> ExplainNode {
    let mut described = node.clone();
    if let Some(object) = described.as_object_mut() {
        object.remove("Plans");
        object.remove("Node Type");
        object.remove("Table Name");
    }
    ExplainNode {
        operation: node
            .get("Node Type")
            .and_then(Value::as_str)
            .unwrap_or("PLAN")
            .to_string(),
        relation: node
            .get("Table Name")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        startup_cost: None,
        total_cost: None,
        estimated_rows: None,
        actual_time_ms: None,
        actual_rows: None,
        // The description without its step name and children, however the server spells it.
        detail: (!described.is_null() && described != json!({}))
            .then(|| serde_json::to_string(&described).unwrap_or_default()),
        children: node
            .get("Plans")
            .and_then(Value::as_array)
            .map(|plans| plans.iter().map(json_node).collect())
            .unwrap_or_default(),
    }
}

/// The tree of a plain `EXPLAIN`: one line per step, each indented under the step it belongs
/// to. `Expression ((a + 1))` reads as the step `Expression` doing `(a + 1)`, and
/// `ReadFromMergeTree (db.table)` as reading `db.table`.
fn text_plan(lines: &[String]) -> ExplainPlan {
    let steps: Vec<(usize, &str)> = lines
        .iter()
        .filter_map(|line| {
            let text = line.trim();
            (!text.is_empty()).then(|| (line.len() - line.trim_start().len(), text))
        })
        .collect();
    let roots: Vec<ExplainNode> = top_level(&steps)
        .iter()
        .map(|&ix| text_node(&steps, ix))
        .collect();
    ExplainPlan {
        root: match roots.len() {
            1 => roots
                .into_iter()
                .next()
                .unwrap_or_else(|| empty_node("QUERY PLAN")),
            _ => ExplainNode {
                children: roots,
                ..empty_node("QUERY PLAN")
            },
        },
        total_cost: None,
        execution_time_ms: None,
        raw_json: json!(outline(&steps)),
    }
}

/// A plan step with a name and nothing else known about it.
fn empty_node(operation: &str) -> ExplainNode {
    ExplainNode {
        operation: operation.into(),
        relation: None,
        startup_cost: None,
        total_cost: None,
        estimated_rows: None,
        actual_time_ms: None,
        actual_rows: None,
        detail: None,
        children: Vec::new(),
    }
}

/// The plan as an outline, each step with its depth: how many distinct indentations are
/// shallower than its own.
fn outline(steps: &[(usize, &str)]) -> Vec<Value> {
    let mut levels: Vec<usize> = steps.iter().map(|(indent, _)| *indent).collect();
    levels.sort_unstable();
    levels.dedup();
    steps
        .iter()
        .map(|(indent, text)| {
            json!({ "depth": levels.iter().filter(|level| **level < *indent).count(), "text": text })
        })
        .collect()
}

/// Indices of the steps that sit at the shallowest indentation.
fn top_level(steps: &[(usize, &str)]) -> Vec<usize> {
    let shallowest = steps.iter().map(|(indent, _)| *indent).min().unwrap_or(0);
    steps
        .iter()
        .enumerate()
        .filter(|(_, (indent, _))| *indent == shallowest)
        .map(|(ix, _)| ix)
        .collect()
}

/// The step at `index` with the steps indented under it, up to the next line that is not
/// indented more deeply.
fn text_node(steps: &[(usize, &str)], index: usize) -> ExplainNode {
    let (indent, text) = steps[index];
    let end = (index + 1..=steps.len())
        .find(|&ix| ix == steps.len() || steps[ix].0 <= indent)
        .unwrap_or(steps.len());
    // Only the shallowest of the deeper steps belong to this one; the rest belong to those.
    let child_indent = steps[index + 1..end]
        .iter()
        .map(|(indent, _)| *indent)
        .min();
    let children = child_indent.map_or_else(Vec::new, |child_indent| {
        (index + 1..end)
            .filter(|&ix| steps[ix].0 == child_indent)
            .map(|ix| text_node(steps, ix))
            .collect()
    });
    let (operation, relation, detail) = split_step(text);
    ExplainNode {
        relation,
        detail,
        children,
        ..empty_node(&operation)
    }
}

/// Splits `Name (what)` into its name and what it does; a `db.table` in the parentheses
/// names a relation rather than a computation.
fn split_step(text: &str) -> (String, Option<String>, Option<String>) {
    let Some((name, rest)) = text.split_once(" (") else {
        return (text.to_string(), None, None);
    };
    let Some(mut inside) = rest.strip_suffix(')') else {
        return (text.to_string(), None, None);
    };
    // `Expression ((a + 1))` wraps what the step does in parentheses of its own.
    if inside.starts_with('(') && inside.ends_with(')') {
        inside = &inside[1..inside.len() - 1];
    }
    let names_a_relation = !inside.is_empty()
        && inside
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
    if names_a_relation {
        (name.to_string(), Some(inside.to_string()), None)
    } else {
        (name.to_string(), None, Some(inside.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_json_plan_keeps_its_tree() {
        let plan = json!({
            "explain_api_version": "1",
            "query_plan": {
                "Node Type": "Expression",
                "Expression": {"inputs": [], "actions": "PROJECT"},
                "Plans": [
                    {"Node Type": "ReadFromMergeTree", "Table Name": "default.events"},
                    {"Node Type": "Projection"}
                ]
            }
        });
        let shown = json_plan(&plan);
        assert_eq!(shown.root.operation, "Expression");
        // The description is the step as it came, without its name, table and children. (It is
        // read back rather than spelled out: the key order is the JSON library's to choose.)
        let detail = shown.root.detail.as_deref().expect("a description");
        assert_eq!(
            serde_json::from_str::<Value>(detail).unwrap(),
            json!({ "Expression": { "inputs": [], "actions": "PROJECT" } })
        );
        assert_eq!(shown.root.children.len(), 2);
        let read = &shown.root.children[0];
        assert_eq!(read.operation, "ReadFromMergeTree");
        assert_eq!(read.relation.as_deref(), Some("default.events"));
        assert_eq!(read.detail, None);
        assert_eq!(shown.raw_json, plan);

        // Joined lines are what an `EXPLAIN` response arrives as.
        let lines: Vec<String> = serde_json::to_string_pretty(&plan)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(plan_from(&lines).root.operation, "Expression");
    }

    #[test]
    fn a_text_plan_nests_by_indentation() {
        let lines = [
            "Expression ((Projection + 0))",
            "  Projection (column + 0)",
            "  ReadFromMergeTree (default.events)",
            "    Filter ((column = 1))",
        ]
        .map(str::to_string);
        let shown = text_plan(&lines);
        assert_eq!(shown.root.operation, "Expression");
        assert_eq!(shown.root.detail.as_deref(), Some("Projection + 0"));
        assert!(shown.total_cost.is_none() && shown.execution_time_ms.is_none());
        assert_eq!(shown.root.children.len(), 2);
        let read = &shown.root.children[1];
        assert_eq!(read.operation, "ReadFromMergeTree");
        assert_eq!(read.relation.as_deref(), Some("default.events"));
        assert_eq!(read.children.len(), 1);
        assert_eq!(read.children[0].operation, "Filter");
        assert_eq!(shown.raw_json[3]["depth"], 2);

        // Several steps at the top level hang off one root; nothing at all is still a plan.
        assert_eq!(
            text_plan(&["a".to_string(), "b".to_string()])
                .root
                .children
                .len(),
            2
        );
        assert_eq!(text_plan(&[]).root.operation, "QUERY PLAN");
    }

    #[test]
    fn identifiers_are_quoted_as_whole_names() {
        assert_eq!(quote_ident("a\"b"), "\"a\"\"b\"");
    }
}
