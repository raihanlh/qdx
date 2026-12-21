use std::time::Instant;

use futures::{TryStreamExt, pin_mut};
use qdx_core::{
    BrowseRequest, ColumnMeta, DataValue, ExecutionPolicy, ExplainPlan, MutationResult, QdxError,
    QueryResult, QueryResultKind, Result, StagedEdit, TabularResult, build_sql_browse_query,
    normalize_sql_where_clause, redact_secrets, validate_sql_statements, validate_sql_where_clause,
};
use tokio_postgres::types::ToSql;
use tokio_postgres::{Client, Row};

use crate::decode::RawPgValue;
use crate::explain::parse_pg_explain;

pub fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

/// Formats a `tokio_postgres::Error` with server severity, SQLSTATE code,
/// message, detail, and hint when available instead of generic `"db error"`.
pub fn format_pg_error(err: &tokio_postgres::Error) -> String {
    if let Some(db) = err.as_db_error() {
        let mut msg = format!("{} ({}): {}", db.severity(), db.code().code(), db.message());
        if let Some(detail) = db.detail().filter(|s| !s.is_empty()) {
            msg.push_str(&format!(" — {detail}"));
        }
        if let Some(hint) = db.hint().filter(|s| !s.is_empty()) {
            msg.push_str(&format!(" (hint: {hint})"));
        }
        msg
    } else {
        let base = err.to_string();
        if let Some(src) = std::error::Error::source(err) {
            let src_str = src.to_string();
            if !src_str.is_empty() && !base.contains(&src_str) {
                return format!("{base}: {src_str}");
            }
        }
        base
    }
}

pub fn scrub(err: tokio_postgres::Error, secret: &str) -> QdxError {
    QdxError::Query(redact_secrets(&format_pg_error(&err), &[secret]))
}

pub async fn execute_query(
    client: &mut Client,
    sql: &str,
    policy: &ExecutionPolicy,
    secret_to_redact: &str,
) -> Result<Vec<QueryResult>> {
    let statements = validate_sql_statements(sql, policy)?;
    let mut results = Vec::with_capacity(statements.len());

    let tx_builder = client.build_transaction().read_only(policy.readonly);
    let tx = tx_builder
        .start()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;

    let timeout_stmt = format!("SET LOCAL statement_timeout = '{}ms'", policy.timeout_ms);
    tx.batch_execute(&timeout_stmt)
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;

    for (ix, stmt) in statements.iter().enumerate() {
        let start = Instant::now();
        if !looks_like_row_returning(stmt) {
            let affected = match tx.execute(stmt, &[]).await {
                Ok(n) => n,
                Err(err) => {
                    let _ = tx.rollback().await;
                    return Err(scrub(err, secret_to_redact));
                }
            };
            let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            results.push(QueryResult {
                statement_index: ix,
                elapsed_ms,
                result: QueryResultKind::Mutation(MutationResult {
                    affected_rows: affected,
                    summary: format!("{affected} row(s) affected"),
                }),
                warnings: Vec::new(),
            });
            continue;
        }

        let rows_res = if can_use_server_cursor(stmt, policy.readonly) {
            fetch_via_cursor(&tx, stmt, policy.max_rows).await
        } else {
            fetch_bounded_stream(&tx, stmt, policy.max_rows).await
        };

        match rows_res {
            Ok(rows) => {
                let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                let tabular = rows_to_tabular(&rows, policy.max_rows)?;
                let mut warnings = Vec::new();
                if tabular.truncated {
                    warnings.push(format!("Result truncated at {} row limit", policy.max_rows));
                }
                results.push(QueryResult {
                    statement_index: ix,
                    elapsed_ms,
                    result: QueryResultKind::Tabular(tabular),
                    warnings,
                });
            }
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(scrub(err, secret_to_redact));
            }
        }
    }

    if policy.readonly {
        tx.rollback()
            .await
            .map_err(|err| scrub(err, secret_to_redact))?;
    } else {
        tx.commit()
            .await
            .map_err(|err| scrub(err, secret_to_redact))?;
    }

    Ok(results)
}

async fn fetch_via_cursor(
    tx: &tokio_postgres::Transaction<'_>,
    stmt: &str,
    max_rows: usize,
) -> std::result::Result<Vec<Row>, tokio_postgres::Error> {
    let body = stmt.trim().trim_end_matches(';').trim();
    let declare_sql = format!("DECLARE _qdx_cur NO SCROLL CURSOR FOR {body}");
    tx.batch_execute(&declare_sql).await?;

    let fetch_limit = max_rows.saturating_add(1).min(i32::MAX as usize);
    let fetch_sql = format!("FETCH FORWARD {fetch_limit} FROM _qdx_cur");
    let rows_res = tx.query(&fetch_sql, &[]).await;
    let _ = tx.batch_execute("CLOSE _qdx_cur").await;
    rows_res
}

async fn fetch_bounded_stream(
    tx: &tokio_postgres::Transaction<'_>,
    stmt: &str,
    max_rows: usize,
) -> std::result::Result<Vec<Row>, tokio_postgres::Error> {
    let stream = tx
        .query_raw(stmt, std::iter::empty::<&(dyn ToSql + Sync)>())
        .await?;
    pin_mut!(stream);
    let cap = max_rows.saturating_add(1);
    let mut rows = Vec::with_capacity(cap.min(256));
    while let Some(row) = stream.try_next().await? {
        rows.push(row);
        if rows.len() >= cap {
            break;
        }
    }
    Ok(rows)
}

fn strip_leading_sql_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(after_dash) = s.strip_prefix("--") {
            match after_dash.find('\n') {
                Some(nl) => s = &after_dash[nl + 1..],
                None => return "",
            }
        } else if let Some(after_open) = s.strip_prefix("/*") {
            match after_open.find("*/") {
                Some(end) => s = &after_open[end + 2..],
                None => return "",
            }
        } else {
            return s;
        }
    }
}

fn can_use_server_cursor(stmt: &str, readonly: bool) -> bool {
    let clean = strip_leading_sql_comments(stmt);
    let upper = clean.to_ascii_uppercase();
    if upper.starts_with("SELECT") || upper.starts_with("TABLE") || upper.starts_with("VALUES") {
        // `SELECT ... INTO` creates a table and cannot be wrapped in DECLARE CURSOR.
        return readonly || !upper.contains(" INTO ");
    }
    if upper.starts_with("WITH") {
        return readonly
            || (!upper.contains("INSERT")
                && !upper.contains("UPDATE")
                && !upper.contains("DELETE"));
    }
    false
}

fn looks_like_row_returning(stmt: &str) -> bool {
    let upper = strip_leading_sql_comments(stmt).to_ascii_uppercase();
    upper.starts_with("SELECT")
        || upper.starts_with("WITH")
        || upper.starts_with("SHOW")
        || upper.starts_with("VALUES")
        || upper.starts_with("TABLE")
        || upper.starts_with("EXPLAIN")
        || upper.contains(" RETURNING ")
}

fn rows_to_tabular(rows: &[Row], max_rows: usize) -> Result<TabularResult> {
    let truncated = rows.len() > max_rows;
    let take_count = rows.len().min(max_rows);

    let columns: Vec<ColumnMeta> = rows
        .first()
        .map(|row| {
            row.columns()
                .iter()
                .map(|c| ColumnMeta {
                    name: c.name().to_string(),
                    data_type: c.type_().name().to_string(),
                    nullable: true,
                    is_primary_key: false,
                })
                .collect()
        })
        .unwrap_or_default();

    let mut out_rows = Vec::with_capacity(take_count);
    for row in rows.iter().take(take_count) {
        let mut cells = Vec::with_capacity(row.len());
        for col_ix in 0..row.len() {
            let val: RawPgValue = row
                .try_get(col_ix)
                .map_err(|err| QdxError::Query(format!("column decode error: {err}")))?;
            cells.push(val.0);
        }
        out_rows.push(cells);
    }

    Ok(TabularResult {
        columns,
        rows: out_rows,
        total_rows: (!truncated).then_some(u64::try_from(take_count).unwrap_or(u64::MAX)),
        truncated,
    })
}

pub async fn browse_object(
    client: &mut Client,
    req: &BrowseRequest,
    policy: &ExecutionPolicy,
    secret_to_redact: &str,
) -> Result<QueryResult> {
    let target = format!(
        "{}.{}",
        quote_ident(&req.namespace),
        quote_ident(&req.container)
    );
    let effective_limit = req.limit.min(policy.max_rows);
    let built = build_sql_browse_query(
        &target,
        req.filter.as_deref(),
        req.order_by.as_deref(),
        effective_limit,
        req.offset,
    )?;

    let start = Instant::now();
    let tx = client
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;
    tx.batch_execute(&format!(
        "SET LOCAL statement_timeout = '{}ms'",
        policy.timeout_ms
    ))
    .await
    .map_err(|err| scrub(err, secret_to_redact))?;

    let rows = fetch_bounded_stream(&tx, &built.sql, effective_limit)
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;

    let tabular = rows_to_tabular(&rows, effective_limit)?;
    tx.rollback()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;

    Ok(QueryResult {
        statement_index: 0,
        elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        result: QueryResultKind::Tabular(tabular),
        warnings: Vec::new(),
    })
}

pub async fn explain_query(
    client: &mut Client,
    sql: &str,
    analyze: bool,
    policy: &ExecutionPolicy,
    secret_to_redact: &str,
) -> Result<ExplainPlan> {
    let statements = validate_sql_statements(sql, policy)?;
    let target_stmt = statements
        .first()
        .ok_or_else(|| QdxError::Query("nothing to explain".into()))?;

    let explain_sql = if analyze {
        format!("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {target_stmt}")
    } else {
        format!("EXPLAIN (FORMAT JSON) {target_stmt}")
    };

    let tx = client
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;
    tx.batch_execute(&format!(
        "SET LOCAL statement_timeout = '{}ms'",
        policy.timeout_ms
    ))
    .await
    .map_err(|err| scrub(err, secret_to_redact))?;

    let row = tx
        .query_one(&explain_sql, &[])
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;
    let plan_json: serde_json::Value = row.get(0);
    tx.rollback()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;

    parse_pg_explain(&plan_json)
}

pub async fn apply_staged_edits(
    client: &mut Client,
    edits: &[StagedEdit],
    policy: &ExecutionPolicy,
    secret_to_redact: &str,
) -> Result<MutationResult> {
    if policy.readonly {
        return Err(QdxError::ReadOnlyViolation(
            "cannot apply staged edits while connection is readonly".into(),
        ));
    }
    if edits.is_empty() {
        return Ok(MutationResult {
            affected_rows: 0,
            summary: "No staged edits to apply".into(),
        });
    }

    let tx = client
        .transaction()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;

    let mut total_affected = 0u64;
    for edit in edits {
        if edit.primary_key.is_empty() {
            let _ = tx.rollback().await;
            return Err(QdxError::Query(format!(
                "table '{}.{}' has no primary key for safe row update",
                edit.namespace, edit.container
            )));
        }

        let mut sql = format!(
            "UPDATE {}.{} SET {} = $1 WHERE ",
            quote_ident(&edit.namespace),
            quote_ident(&edit.container),
            quote_ident(&edit.column),
        );
        let mut owned_strings: Vec<String> = Vec::new();
        let mut owned_ints: Vec<i64> = Vec::new();
        let mut owned_bools: Vec<bool> = Vec::new();
        let mut owned_floats: Vec<f64> = Vec::new();

        // Collect values first so references remain valid
        enum ParamSlot {
            Null,
            Str(usize),
            Int(usize),
            Bool(usize),
            Float(usize),
        }

        let push_val = |v: &DataValue,
                        strs: &mut Vec<String>,
                        ints: &mut Vec<i64>,
                        bools: &mut Vec<bool>,
                        floats: &mut Vec<f64>|
         -> ParamSlot {
            match v {
                DataValue::Null => ParamSlot::Null,
                DataValue::Bool(b) => {
                    bools.push(*b);
                    ParamSlot::Bool(bools.len() - 1)
                }
                DataValue::Int(i) => {
                    ints.push(*i);
                    ParamSlot::Int(ints.len() - 1)
                }
                DataValue::Float(f) => {
                    floats.push(*f);
                    ParamSlot::Float(floats.len() - 1)
                }
                other => {
                    strs.push(other.to_display_string());
                    ParamSlot::Str(strs.len() - 1)
                }
            }
        };

        let mut slots = vec![push_val(
            &edit.new_value,
            &mut owned_strings,
            &mut owned_ints,
            &mut owned_bools,
            &mut owned_floats,
        )];

        for (ix, (pk_col, pk_val)) in edit.primary_key.iter().enumerate() {
            if ix > 0 {
                sql.push_str(" AND ");
            }
            let param_num = ix + 2;
            sql.push_str(&format!("{} = ${param_num}", quote_ident(pk_col)));
            slots.push(push_val(
                pk_val,
                &mut owned_strings,
                &mut owned_ints,
                &mut owned_bools,
                &mut owned_floats,
            ));
        }

        let null_opt: Option<String> = None;
        let params: Vec<&(dyn ToSql + Sync)> = slots
            .iter()
            .map(|slot| -> &(dyn ToSql + Sync) {
                match slot {
                    ParamSlot::Null => &null_opt,
                    ParamSlot::Str(i) => &owned_strings[*i],
                    ParamSlot::Int(i) => &owned_ints[*i],
                    ParamSlot::Bool(i) => &owned_bools[*i],
                    ParamSlot::Float(i) => &owned_floats[*i],
                }
            })
            .collect();

        let affected = tx
            .execute(&sql, &params)
            .await
            .map_err(|err| scrub(err, secret_to_redact))?;
        total_affected = total_affected.saturating_add(affected);
    }

    tx.commit()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;

    Ok(MutationResult {
        affected_rows: total_affected,
        summary: format!(
            "Applied {} staged edit(s); {} row(s) updated",
            edits.len(),
            total_affected
        ),
    })
}

pub async fn count_rows(
    client: &mut Client,
    namespace: &str,
    name: &str,
    filter: Option<&str>,
    policy: &ExecutionPolicy,
    secret_to_redact: &str,
) -> Result<u64> {
    let target = format!("{}.{}", quote_ident(namespace), quote_ident(name));
    let mut sql = format!("SELECT COUNT(*)::bigint FROM {target}");
    if let Some(where_clause) = filter
        .map(normalize_sql_where_clause)
        .filter(|s| !s.is_empty())
    {
        validate_sql_where_clause(where_clause)?;
        sql.push_str(" WHERE ");
        sql.push_str(where_clause);
    }

    let tx = client
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;
    tx.batch_execute(&format!(
        "SET LOCAL statement_timeout = '{}ms'",
        policy.timeout_ms
    ))
    .await
    .map_err(|err| scrub(err, secret_to_redact))?;

    let row = tx
        .query_one(&sql, &[])
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;
    let count: i64 = row.get(0);
    tx.rollback()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;
    Ok(u64::try_from(count.max(0)).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_identifiers_safely() {
        assert_eq!(quote_ident("users"), "\"users\"");
        assert_eq!(quote_ident("bad\"name"), "\"bad\"\"name\"");
    }

    #[test]
    fn detects_cursor_eligible_and_row_returning_statements() {
        assert!(looks_like_row_returning("-- comment\nSELECT 1"));
        assert!(looks_like_row_returning(
            "/* hdr */ INSERT INTO t VALUES (1) RETURNING id"
        ));
        assert!(!looks_like_row_returning("UPDATE t SET x = 1"));

        assert!(can_use_server_cursor("SELECT * FROM big_table;", true));
        assert!(can_use_server_cursor(
            "-- lead\nWITH cte AS (SELECT 1) SELECT * FROM cte",
            true
        ));
        assert!(!can_use_server_cursor(
            "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d",
            false
        ));
        assert!(!can_use_server_cursor("SHOW server_version", true));
        assert!(!can_use_server_cursor("EXPLAIN SELECT 1", true));
        assert!(!can_use_server_cursor(
            "INSERT INTO t VALUES (1) RETURNING id",
            false
        ));
    }
}
