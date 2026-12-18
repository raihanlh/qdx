use std::io::Write;

use clap::ValueEnum;
use comfy_table::{Cell, ContentArrangement, Table, presets::UTF8_FULL_CONDENSED};
use qdx_core::{
    DbeaverDiscoveryResult, ExplainNode, ExplainPlan, ObjectSchema, QdxError, QueryDraft,
    QueryResult, QueryResultKind, Result, SanitizedProfile, SchemaTree, TabularResult,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Table,
    Json,
    Jsonl,
    Csv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportFormat {
    Csv,
    Json,
    Jsonl,
}

impl From<ExportFormat> for OutputFormat {
    fn from(value: ExportFormat) -> Self {
        match value {
            ExportFormat::Csv => Self::Csv,
            ExportFormat::Json => Self::Json,
            ExportFormat::Jsonl => Self::Jsonl,
        }
    }
}

pub fn write_profiles<W: Write>(
    writer: &mut W,
    profiles: &[SanitizedProfile],
    format: OutputFormat,
) -> Result<()> {
    match format {
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *writer, profiles)
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            writeln!(writer)?;
        }
        OutputFormat::Jsonl => {
            for p in profiles {
                serde_json::to_writer(&mut *writer, p)
                    .map_err(|err| QdxError::Serialization(err.to_string()))?;
                writeln!(writer)?;
            }
        }
        OutputFormat::Csv => {
            let mut csv_w = csv::Writer::from_writer(writer);
            csv_w
                .write_record([
                    "name", "driver", "env", "readonly", "host", "port", "database", "username",
                    "tls_mode",
                ])
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            for p in profiles {
                csv_w
                    .write_record([
                        p.name.as_str(),
                        p.driver.as_str(),
                        p.env.as_str(),
                        if p.readonly { "true" } else { "false" },
                        p.host.as_str(),
                        &p.port.map_or_else(String::new, |v| v.to_string()),
                        p.database.as_deref().unwrap_or(""),
                        p.username.as_deref().unwrap_or(""),
                        p.tls_mode.as_str(),
                    ])
                    .map_err(|err| QdxError::Serialization(err.to_string()))?;
            }
            csv_w
                .flush()
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
        }
        OutputFormat::Table => {
            if profiles.is_empty() {
                writeln!(writer, "No connection profiles configured.")?;
                return Ok(());
            }
            let mut table = Table::new();
            table
                .load_style(UTF8_FULL_CONDENSED)
                .set_content_arrangement(ContentArrangement::Dynamic)
                .set_header(["Name", "Driver", "Env", "Readonly", "Endpoint", "Database"]);
            for p in profiles {
                let endpoint = match p.port {
                    Some(port) => format!("{}:{port}", p.host),
                    None => p.host.clone(),
                };
                table.add_row([
                    p.name.as_str(),
                    p.driver.display_name(),
                    p.env.as_str(),
                    if p.readonly { "readonly" } else { "rw" },
                    &endpoint,
                    p.database.as_deref().unwrap_or("-"),
                ]);
            }
            writeln!(writer, "{table}")?;
        }
    }
    Ok(())
}

pub fn write_schema_tree<W: Write>(
    writer: &mut W,
    tree: &SchemaTree,
    format: OutputFormat,
) -> Result<()> {
    match format {
        OutputFormat::Json | OutputFormat::Jsonl => {
            serde_json::to_writer_pretty(&mut *writer, tree)
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            writeln!(writer)?;
        }
        OutputFormat::Csv => {
            let mut csv_w = csv::Writer::from_writer(writer);
            csv_w
                .write_record([
                    "namespace",
                    "kind",
                    "object",
                    "object_kind",
                    "estimated_rows",
                ])
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            for ns in &tree.namespaces {
                let ns_kind = format!("{:?}", ns.kind).to_lowercase();
                for obj in &ns.containers {
                    csv_w
                        .write_record([
                            ns.name.as_str(),
                            ns_kind.as_str(),
                            obj.name.as_str(),
                            obj.kind.label(),
                            &obj.estimated_rows
                                .map_or_else(String::new, |v| v.to_string()),
                        ])
                        .map_err(|err| QdxError::Serialization(err.to_string()))?;
                }
            }
            csv_w
                .flush()
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
        }
        OutputFormat::Table => {
            let mut table = Table::new();
            table
                .load_style(UTF8_FULL_CONDENSED)
                .set_content_arrangement(ContentArrangement::Dynamic)
                .set_header(["Namespace", "Object", "Kind", "Est. Rows"]);
            for ns in &tree.namespaces {
                for obj in &ns.containers {
                    table.add_row([
                        ns.name.as_str(),
                        obj.name.as_str(),
                        obj.kind.label(),
                        &obj.estimated_rows
                            .map_or_else(|| "-".to_string(), |v| v.to_string()),
                    ]);
                }
            }
            writeln!(writer, "{table}")?;
        }
    }
    Ok(())
}

pub fn write_object_schema<W: Write>(
    writer: &mut W,
    schema: &ObjectSchema,
    format: OutputFormat,
) -> Result<()> {
    match format {
        OutputFormat::Json | OutputFormat::Jsonl => {
            serde_json::to_writer_pretty(&mut *writer, schema)
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            writeln!(writer)?;
        }
        OutputFormat::Csv => {
            let mut csv_w = csv::Writer::from_writer(writer);
            csv_w
                .write_record(["field", "type", "nullable", "primary_key", "default"])
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            for f in &schema.fields {
                csv_w
                    .write_record([
                        f.name.as_str(),
                        f.data_type.as_str(),
                        if f.nullable { "true" } else { "false" },
                        if f.is_primary_key { "true" } else { "false" },
                        f.default_value.as_deref().unwrap_or(""),
                    ])
                    .map_err(|err| QdxError::Serialization(err.to_string()))?;
            }
            csv_w
                .flush()
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
        }
        OutputFormat::Table => {
            writeln!(
                writer,
                "{}.{} ({})",
                schema.namespace,
                schema.name,
                schema.kind.label()
            )?;
            let mut table = Table::new();
            table
                .load_style(UTF8_FULL_CONDENSED)
                .set_content_arrangement(ContentArrangement::Dynamic)
                .set_header(["Field", "Type", "Nullable", "PK", "Default"]);
            for f in &schema.fields {
                table.add_row([
                    f.name.as_str(),
                    f.data_type.as_str(),
                    if f.nullable { "yes" } else { "no" },
                    if f.is_primary_key { "PK" } else { "" },
                    f.default_value.as_deref().unwrap_or("-"),
                ]);
            }
            writeln!(writer, "{table}")?;

            if !schema.foreign_keys.is_empty() {
                writeln!(writer, "\nForeign keys:")?;
                for fk in &schema.foreign_keys {
                    writeln!(
                        writer,
                        "  {} ({}) -> {}.{}.{}",
                        fk.name,
                        fk.column,
                        fk.referenced_schema,
                        fk.referenced_table,
                        fk.referenced_column
                    )?;
                }
            }
            if !schema.indexes.is_empty() {
                writeln!(writer, "\nIndexes:")?;
                for idx in &schema.indexes {
                    writeln!(
                        writer,
                        "  {} ({}){}",
                        idx.name,
                        idx.columns.join(", "),
                        if idx.is_unique { " [unique]" } else { "" }
                    )?;
                }
            }
        }
    }
    Ok(())
}

pub fn write_query_results<W: Write>(
    writer: &mut W,
    results: &[QueryResult],
    format: OutputFormat,
) -> Result<()> {
    match format {
        OutputFormat::Json => {
            if results.len() == 1 {
                let records = results[0].to_json_records();
                serde_json::to_writer_pretty(&mut *writer, &records)
                    .map_err(|err| QdxError::Serialization(err.to_string()))?;
            } else {
                let multi: Vec<Vec<serde_json::Value>> =
                    results.iter().map(QueryResult::to_json_records).collect();
                serde_json::to_writer_pretty(&mut *writer, &multi)
                    .map_err(|err| QdxError::Serialization(err.to_string()))?;
            }
            writeln!(writer)?;
        }
        OutputFormat::Jsonl => {
            for res in results {
                for rec in res.to_json_records() {
                    serde_json::to_writer(&mut *writer, &rec)
                        .map_err(|err| QdxError::Serialization(err.to_string()))?;
                    writeln!(writer)?;
                }
            }
        }
        OutputFormat::Csv => {
            for res in results {
                if let Some(tab) = res.as_tabular() {
                    write_tabular_csv(&mut *writer, &tab)?;
                } else if let QueryResultKind::Mutation(m) = &res.result {
                    writeln!(writer, "affected_rows,summary")?;
                    writeln!(
                        writer,
                        "{},\"{}\"",
                        m.affected_rows,
                        m.summary.replace('"', "\"\"")
                    )?;
                }
            }
        }
        OutputFormat::Table => {
            for (ix, res) in results.iter().enumerate() {
                if results.len() > 1 {
                    writeln!(writer, "-- Result {} ({} ms) --", ix + 1, res.elapsed_ms)?;
                }
                match &res.result {
                    QueryResultKind::Tabular(t) => write_tabular_table(&mut *writer, t)?,
                    QueryResultKind::Documents(d) => {
                        write_tabular_table(&mut *writer, &d.to_tabular())?
                    }
                    QueryResultKind::Mutation(m) => {
                        writeln!(writer, "{} ({} ms)", m.summary, res.elapsed_ms)?;
                    }
                }
                for w in &res.warnings {
                    writeln!(writer, "Warning: {w}")?;
                }
            }
        }
    }
    Ok(())
}

fn write_tabular_table<W: Write>(writer: &mut W, tab: &TabularResult) -> Result<()> {
    if tab.columns.is_empty() {
        writeln!(writer, "(0 columns)")?;
        return Ok(());
    }
    let mut table = Table::new();
    table
        .load_style(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(tab.columns.iter().map(|c| c.name.as_str()));

    for row in &tab.rows {
        let cells: Vec<Cell> = row
            .iter()
            .map(|val| {
                let mut cell = Cell::new(val.to_display_string());
                if val.is_numeric() {
                    cell = cell.set_alignment(comfy_table::CellAlignment::Right);
                }
                cell
            })
            .collect();
        table.add_row(cells);
    }

    writeln!(writer, "{table}")?;
    writeln!(
        writer,
        "({} row(s){})",
        tab.rows.len(),
        if tab.truncated { ", truncated" } else { "" }
    )?;
    Ok(())
}

fn write_tabular_csv<W: Write>(writer: &mut W, tab: &TabularResult) -> Result<()> {
    let mut csv_w = csv::Writer::from_writer(writer);
    csv_w
        .write_record(tab.columns.iter().map(|c| c.name.as_str()))
        .map_err(|err| QdxError::Serialization(err.to_string()))?;
    for row in &tab.rows {
        let record: Vec<String> = row
            .iter()
            .map(|v| {
                if v.is_null() {
                    String::new()
                } else {
                    v.to_display_string()
                }
            })
            .collect();
        csv_w
            .write_record(&record)
            .map_err(|err| QdxError::Serialization(err.to_string()))?;
    }
    csv_w
        .flush()
        .map_err(|err| QdxError::Serialization(err.to_string()))?;
    Ok(())
}

pub fn write_explain_plan<W: Write>(
    writer: &mut W,
    plan: &ExplainPlan,
    format: OutputFormat,
) -> Result<()> {
    match format {
        OutputFormat::Json | OutputFormat::Jsonl => {
            serde_json::to_writer_pretty(&mut *writer, plan)
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            writeln!(writer)?;
        }
        OutputFormat::Csv | OutputFormat::Table => {
            write_explain_node(writer, &plan.root, 0)?;
            if let Some(ms) = plan.execution_time_ms {
                writeln!(writer, "Execution time: {ms:.3} ms")?;
            }
        }
    }
    Ok(())
}

fn write_explain_node<W: Write>(writer: &mut W, node: &ExplainNode, depth: usize) -> Result<()> {
    let indent = "  ".repeat(depth);
    let rel = node
        .relation
        .as_deref()
        .map_or(String::new(), |r| format!(" on {r}"));
    let cost = match (node.startup_cost, node.total_cost) {
        (Some(s), Some(t)) => format!(" (cost={s:.2}..{t:.2})"),
        _ => String::new(),
    };
    let rows = node
        .estimated_rows
        .map_or(String::new(), |r| format!(" rows={r}"));
    let actual = node
        .actual_time_ms
        .map_or(String::new(), |t| format!(" actual={t:.3}ms"));
    writeln!(
        writer,
        "{indent}-> {}{rel}{cost}{rows}{actual}",
        node.operation
    )?;
    if let Some(detail) = &node.detail {
        writeln!(writer, "{indent}   {detail}")?;
    }
    for child in &node.children {
        write_explain_node(writer, child, depth + 1)?;
    }
    Ok(())
}

pub fn write_drafts<W: Write>(
    writer: &mut W,
    drafts: &[QueryDraft],
    format: OutputFormat,
) -> Result<()> {
    match format {
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *writer, drafts)
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            writeln!(writer)?;
        }
        OutputFormat::Jsonl => {
            for d in drafts {
                serde_json::to_writer(&mut *writer, d)
                    .map_err(|err| QdxError::Serialization(err.to_string()))?;
                writeln!(writer)?;
            }
        }
        OutputFormat::Csv => {
            let mut csv_w = csv::Writer::from_writer(writer);
            csv_w
                .write_record(["id", "connection", "title", "risk", "status", "query"])
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            for d in drafts {
                csv_w
                    .write_record([
                        d.id.as_str(),
                        d.connection.as_str(),
                        d.title.as_str(),
                        d.risk.label(),
                        &format!("{:?}", d.status).to_lowercase(),
                        d.query.as_str(),
                    ])
                    .map_err(|err| QdxError::Serialization(err.to_string()))?;
            }
            csv_w
                .flush()
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
        }
        OutputFormat::Table => {
            if drafts.is_empty() {
                writeln!(writer, "No MCP query drafts.")?;
                return Ok(());
            }
            let mut table = Table::new();
            table
                .load_style(UTF8_FULL_CONDENSED)
                .set_content_arrangement(ContentArrangement::Dynamic)
                .set_header(["ID", "Connection", "Title", "Risk", "Status", "Rationale"]);
            for d in drafts {
                table.add_row([
                    d.id.as_str(),
                    d.connection.as_str(),
                    d.title.as_str(),
                    d.risk.label(),
                    &format!("{:?}", d.status).to_lowercase(),
                    d.rationale.as_str(),
                ]);
            }
            writeln!(writer, "{table}")?;
        }
    }
    Ok(())
}

pub fn write_dbeaver_discovery<W: Write>(
    writer: &mut W,
    discovery: &DbeaverDiscoveryResult,
) -> Result<()> {
    writeln!(
        writer,
        "DBeaver workspace: {}",
        discovery.workspace_dir.display()
    )?;
    if let Some(note) = &discovery.credentials_note {
        writeln!(writer, "Note: {note}")?;
    }
    if discovery.candidates.is_empty() {
        writeln!(writer, "No connections found in data-sources.json.")?;
        return Ok(());
    }
    let mut table = Table::new();
    table
        .load_style(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(["Profile", "Driver", "Status", "Env", "Endpoint", "Saved PW"]);
    for c in &discovery.candidates {
        let status = if c.driver_kind.is_some() {
            "supported"
        } else {
            "coming soon"
        };
        let endpoint = match c.port {
            Some(p) => format!("{}:{p}", c.host),
            None => c.host.clone(),
        };
        table.add_row([
            c.suggested_profile_name.as_str(),
            c.raw_driver.as_str(),
            status,
            c.env.as_str(),
            &endpoint,
            if c.has_saved_password { "yes" } else { "no" },
        ]);
    }
    writeln!(writer, "{table}")?;
    Ok(())
}
