use std::borrow::Cow;
use std::io::Write;

use clap::ValueEnum;
use comfy_table::{Cell, ContentArrangement, Table, presets::UTF8_FULL_CONDENSED};
use qdx_core::export::neutralize_spreadsheet_cell;
use qdx_core::{
    ApiKeyRecord, CreatedApiKey, DbeaverDiscoveryResult, DbeaverImportReport, DataValue,
    ExplainNode, ExplainPlan, ObjectSchema, QdxError, QueryDraft, QueryResult, QueryResultKind,
    RemoteHostConfig, RemoteSyncResult, Result, SanitizedProfile, SchemaTree, TabularResult,
};

/// Maximum number of characters of a draft's query shown in the table listing.
const DRAFT_QUERY_PREVIEW_CHARS: usize = 80;

/// Escapes terminal control characters (C0, C1 and DEL) in text that originates from a
/// database, a remote host or an agent, so a value cannot smuggle escape sequences into the
/// operator's terminal (hidden or forged rows, OSC 52 clipboard writes, OSC 8 links).
/// Newlines are preserved so multi-line cells and EXPLAIN details still render.
#[must_use]
pub fn sanitize_terminal_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\n' => out.push('\n'),
            '\u{80}'..='\u{9f}' => out.push_str(&format!("\\u{{{:x}}}", u32::from(ch))),
            '\u{0}'..='\u{1f}' | '\u{7f}' => out.push_str(&format!("\\x{:02x}", u32::from(ch))),
            _ => out.push(ch),
        }
    }
    out
}

/// Writes one CSV record after neutralising every cell against spreadsheet formula injection:
/// a cell whose first non-whitespace character is `=`, `+`, `-` or `@`, or that starts with
/// TAB/CR, gets a leading apostrophe and bare carriage returns are flattened.
fn write_neutralized_csv_record<W: Write>(
    csv_w: &mut csv::Writer<W>,
    cells: &[&str],
) -> Result<()> {
    let neutralized: Vec<Cow<'_, str>> = cells
        .iter()
        .map(|cell| neutralize_spreadsheet_cell(cell))
        .collect();
    let record: Vec<&str> = neutralized.iter().map(|cell| cell.as_ref()).collect();
    csv_w
        .write_record(&record)
        .map_err(|err| QdxError::Serialization(err.to_string()))
}

/// Returns `true` when `s` is a plain decimal literal: an optional leading `-`, one or more
/// ASCII digits and an optional fraction (`.` followed by one or more ASCII digits), with
/// nothing else.
///
/// `DataValue::Decimal` is an opaque string on the wire: local drivers only produce numeric
/// text, but a federated remote host decides the raw value, so only this strict shape is
/// trusted to be a number.
fn is_plain_decimal(s: &str) -> bool {
    let digits = s.strip_prefix('-').unwrap_or(s);
    let (int_part, frac_part) = match digits.split_once('.') {
        Some((int_part, frac_part)) => (int_part, Some(frac_part)),
        None => (digits, None),
    };
    let is_digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    is_digits(int_part) && frac_part.is_none_or(is_digits)
}

/// Renders a query-result cell for CSV output. Text-like values are neutralised against
/// spreadsheet formula injection, while NULL, booleans and numbers keep their verbatim form
/// so negative numbers stay numeric. A `Decimal` keeps its verbatim form only when it is a
/// plain decimal literal (see `is_plain_decimal`); any other string is neutralised like text.
fn csv_data_cell(value: &DataValue) -> Cow<'_, str> {
    match value {
        DataValue::Null => Cow::Borrowed(""),
        DataValue::String(s)
        | DataValue::Timestamp(s)
        | DataValue::Uuid(s)
        | DataValue::ObjectId(s) => neutralize_spreadsheet_cell(s),
        DataValue::Decimal(s) if !is_plain_decimal(s) => neutralize_spreadsheet_cell(s),
        other => Cow::Owned(other.to_display_string()),
    }
}

/// Single-line, bounded preview of a draft query for the table listing: control characters
/// are escaped (CRLF line breaks are normalised first), whitespace is collapsed so multi-line
/// SQL stays on one row, and long queries are truncated with an ellipsis.
fn draft_query_preview(query: &str) -> String {
    let flattened = sanitize_terminal_text(&query.replace("\r\n", "\n"))
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut chars = flattened.chars();
    let mut preview: String = chars.by_ref().take(DRAFT_QUERY_PREVIEW_CHARS).collect();
    if chars.next().is_some() {
        preview.push('…');
    }
    preview
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SimpleFormat {
    Table,
    Json,
    Yaml,
}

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
            write_neutralized_csv_record(
                &mut csv_w,
                &[
                    "name", "source", "driver", "env", "readonly", "host", "port", "database",
                    "username", "tls_mode",
                ],
            )?;
            for p in profiles {
                let source = p
                    .remote
                    .as_ref()
                    .map_or_else(|| "local".to_string(), |r| format!("remote:{}", r.remote_name));
                let port = p.port.map_or_else(String::new, |v| v.to_string());
                write_neutralized_csv_record(
                    &mut csv_w,
                    &[
                        p.name.as_str(),
                        source.as_str(),
                        p.driver.as_str(),
                        p.env.as_str(),
                        if p.readonly { "true" } else { "false" },
                        p.host.as_str(),
                        port.as_str(),
                        p.database.as_deref().unwrap_or(""),
                        p.username.as_deref().unwrap_or(""),
                        p.tls_mode.as_str(),
                    ],
                )?;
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
                .set_header([
                    "Name", "Source", "Driver", "Env", "Readonly", "Endpoint", "Database",
                ]);
            for p in profiles {
                let source = p
                    .remote
                    .as_ref()
                    .map_or_else(|| "local".to_string(), |r| format!("remote:{}", r.remote_name));
                let endpoint = match p.port {
                    Some(port) => format!("{}:{port}", p.host),
                    None => p.host.clone(),
                };
                // A federated profile's name, host and database are chosen by the remote host.
                let readonly = if p.readonly { "readonly" } else { "rw" };
                table.add_row([
                    sanitize_terminal_text(&p.name),
                    sanitize_terminal_text(&source),
                    p.driver.display_name().to_string(),
                    p.env.as_str().to_string(),
                    readonly.to_string(),
                    sanitize_terminal_text(&endpoint),
                    sanitize_terminal_text(p.database.as_deref().unwrap_or("-")),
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
            write_neutralized_csv_record(
                &mut csv_w,
                &[
                    "namespace",
                    "kind",
                    "object",
                    "object_kind",
                    "estimated_rows",
                ],
            )?;
            for ns in &tree.namespaces {
                let ns_kind = format!("{:?}", ns.kind).to_lowercase();
                for obj in &ns.containers {
                    let estimated_rows = obj
                        .estimated_rows
                        .map_or_else(String::new, |v| v.to_string());
                    write_neutralized_csv_record(
                        &mut csv_w,
                        &[
                            ns.name.as_str(),
                            ns_kind.as_str(),
                            obj.name.as_str(),
                            obj.kind.label(),
                            estimated_rows.as_str(),
                        ],
                    )?;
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
                        sanitize_terminal_text(&ns.name),
                        sanitize_terminal_text(&obj.name),
                        obj.kind.label().to_string(),
                        obj.estimated_rows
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
            write_neutralized_csv_record(
                &mut csv_w,
                &["field", "type", "nullable", "primary_key", "default"],
            )?;
            for f in &schema.fields {
                write_neutralized_csv_record(
                    &mut csv_w,
                    &[
                        f.name.as_str(),
                        f.data_type.as_str(),
                        if f.nullable { "true" } else { "false" },
                        if f.is_primary_key { "true" } else { "false" },
                        f.default_value.as_deref().unwrap_or(""),
                    ],
                )?;
            }
            csv_w
                .flush()
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
        }
        OutputFormat::Table => {
            writeln!(
                writer,
                "{}.{} ({})",
                sanitize_terminal_text(&schema.namespace),
                sanitize_terminal_text(&schema.name),
                schema.kind.label()
            )?;
            let mut table = Table::new();
            table
                .load_style(UTF8_FULL_CONDENSED)
                .set_content_arrangement(ContentArrangement::Dynamic)
                .set_header(["Field", "Type", "Nullable", "PK", "Default"]);
            for f in &schema.fields {
                let nullable = if f.nullable { "yes" } else { "no" };
                let primary_key = if f.is_primary_key { "PK" } else { "" };
                table.add_row([
                    sanitize_terminal_text(&f.name),
                    sanitize_terminal_text(&f.data_type),
                    nullable.to_string(),
                    primary_key.to_string(),
                    sanitize_terminal_text(f.default_value.as_deref().unwrap_or("-")),
                ]);
            }
            writeln!(writer, "{table}")?;

            if !schema.foreign_keys.is_empty() {
                writeln!(writer, "\nForeign keys:")?;
                for fk in &schema.foreign_keys {
                    writeln!(
                        writer,
                        "  {} ({}) -> {}.{}.{}",
                        sanitize_terminal_text(&fk.name),
                        sanitize_terminal_text(&fk.column),
                        sanitize_terminal_text(&fk.referenced_schema),
                        sanitize_terminal_text(&fk.referenced_table),
                        sanitize_terminal_text(&fk.referenced_column)
                    )?;
                }
            }
            if !schema.indexes.is_empty() {
                writeln!(writer, "\nIndexes:")?;
                for idx in &schema.indexes {
                    writeln!(
                        writer,
                        "  {} ({}){}",
                        sanitize_terminal_text(&idx.name),
                        sanitize_terminal_text(&idx.columns.join(", ")),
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
                        neutralize_spreadsheet_cell(&m.summary.replace('"', "\"\""))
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
                        writeln!(
                            writer,
                            "{} ({} ms)",
                            sanitize_terminal_text(&m.summary),
                            res.elapsed_ms
                        )?;
                    }
                }
                for w in &res.warnings {
                    writeln!(writer, "Warning: {}", sanitize_terminal_text(w))?;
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
        .set_header(
            tab.columns
                .iter()
                .map(|c| sanitize_terminal_text(&c.name)),
        );

    for row in &tab.rows {
        let cells: Vec<Cell> = row
            .iter()
            .map(|val| {
                let mut cell = Cell::new(sanitize_terminal_text(&val.to_display_string()));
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
    let headers: Vec<&str> = tab.columns.iter().map(|c| c.name.as_str()).collect();
    write_neutralized_csv_record(&mut csv_w, &headers)?;
    for row in &tab.rows {
        let cells: Vec<Cow<'_, str>> = row.iter().map(csv_data_cell).collect();
        let record: Vec<&str> = cells.iter().map(|cell| cell.as_ref()).collect();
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
    let rel = node.relation.as_deref().map_or(String::new(), |r| {
        format!(" on {}", sanitize_terminal_text(r))
    });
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
        sanitize_terminal_text(&node.operation)
    )?;
    if let Some(detail) = &node.detail {
        writeln!(writer, "{indent}   {}", sanitize_terminal_text(detail))?;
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
            write_neutralized_csv_record(
                &mut csv_w,
                &["id", "connection", "title", "risk", "status", "query"],
            )?;
            for d in drafts {
                let status = format!("{:?}", d.status).to_lowercase();
                write_neutralized_csv_record(
                    &mut csv_w,
                    &[
                        d.id.as_str(),
                        d.connection.as_str(),
                        d.title.as_str(),
                        d.risk.label(),
                        status.as_str(),
                        d.query.as_str(),
                    ],
                )?;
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
                .set_header([
                    "ID", "Connection", "Title", "Risk", "Status", "Rationale", "Query",
                ]);
            for d in drafts {
                table.add_row(vec![
                    Cell::new(sanitize_terminal_text(&d.id)),
                    Cell::new(sanitize_terminal_text(&d.connection)),
                    Cell::new(sanitize_terminal_text(&d.title)),
                    Cell::new(d.risk.label()),
                    Cell::new(format!("{:?}", d.status).to_lowercase()),
                    Cell::new(sanitize_terminal_text(&d.rationale)),
                    Cell::new(draft_query_preview(&d.query)),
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
    // Everything shown here is read from a workspace another party may have authored, so each
    // piece of text is escaped before it reaches the terminal.
    writeln!(
        writer,
        "DBeaver workspace: {}",
        sanitize_terminal_text(&discovery.workspace_dir.display().to_string())
    )?;
    if let Some(note) = &discovery.credentials_note {
        writeln!(writer, "Note: {}", sanitize_terminal_text(note))?;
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
        let saved_pw = if c.has_saved_password { "yes" } else { "no" };
        table.add_row([
            sanitize_terminal_text(&c.suggested_profile_name),
            sanitize_terminal_text(&c.raw_driver),
            status.to_string(),
            c.env.as_str().to_string(),
            sanitize_terminal_text(&endpoint),
            saved_pw.to_string(),
        ]);
    }
    writeln!(writer, "{table}")?;
    Ok(())
}

/// Prints the outcome of a DBeaver import: imported profiles, skipped candidates with the
/// reason, and any warnings. Names and reasons echo workspace-supplied text, so they are
/// escaped exactly like `write_dbeaver_discovery`.
pub fn write_dbeaver_import_report<W: Write>(
    writer: &mut W,
    report: &DbeaverImportReport,
) -> Result<()> {
    writeln!(
        writer,
        "Imported {} connection(s) from DBeaver ({} skipped).",
        report.imported.len(),
        report.skipped.len()
    )?;
    for name in &report.imported {
        writeln!(writer, "  + {}", sanitize_terminal_text(name))?;
    }
    for (name, reason) in &report.skipped {
        writeln!(
            writer,
            "  - {}: {}",
            sanitize_terminal_text(name),
            sanitize_terminal_text(reason)
        )?;
    }
    for warn in &report.warnings {
        writeln!(writer, "Warning: {}", sanitize_terminal_text(warn))?;
    }
    Ok(())
}

pub fn write_api_keys<W: Write>(
    writer: &mut W,
    keys: &[ApiKeyRecord],
    format: SimpleFormat,
) -> Result<()> {
    match format {
        SimpleFormat::Json => {
            serde_json::to_writer_pretty(&mut *writer, keys)
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            writeln!(writer)?;
        }
        SimpleFormat::Yaml => {
            let yaml = serde_yaml_ng::to_string(keys)
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            write!(writer, "{yaml}")?;
        }
        SimpleFormat::Table => {
            if keys.is_empty() {
                writeln!(writer, "No API keys configured.")?;
                return Ok(());
            }
            let mut table = Table::new();
            table
                .load_style(UTF8_FULL_CONDENSED)
                .set_content_arrangement(ContentArrangement::Dynamic)
                .set_header([
                    "ID",
                    "Label",
                    "Prefix",
                    "Connections",
                    "Access",
                    "Status",
                    "Expires",
                ]);
            for k in keys {
                let scope = if k.is_all_connections() {
                    "* (all)".to_string()
                } else {
                    k.connections.join(", ")
                };
                let access = if k.allow_write { "read/write" } else { "read-only" };
                let status = if !k.enabled {
                    "disabled"
                } else if k.expires_at.is_some_and(|exp| exp <= chrono::Utc::now()) {
                    "expired"
                } else {
                    "active"
                };
                let exp = k
                    .expires_at
                    .map_or_else(|| "-".to_string(), |d| d.to_rfc3339());
                table.add_row([
                    k.id.as_str(),
                    k.label.as_str(),
                    k.key_prefix.as_str(),
                    scope.as_str(),
                    access,
                    status,
                    exp.as_str(),
                ]);
            }
            writeln!(writer, "{table}")?;
        }
    }
    Ok(())
}

pub fn write_created_api_key<W: Write>(
    writer: &mut W,
    created: &CreatedApiKey,
    format: SimpleFormat,
) -> Result<()> {
    #[derive(serde::Serialize)]
    struct CreatedPayload<'a> {
        id: &'a str,
        label: &'a str,
        api_key: &'a str,
        key_sha256: &'a str,
        connections: &'a [String],
        allow_write: bool,
        max_rows: Option<usize>,
        timeout_ms: Option<u64>,
        expires_at: Option<chrono::DateTime<chrono::Utc>>,
    }

    let payload = CreatedPayload {
        id: &created.record.id,
        label: &created.record.label,
        api_key: created.raw_key.expose(),
        key_sha256: &created.record.key_sha256,
        connections: &created.record.connections,
        allow_write: created.record.allow_write,
        max_rows: created.record.max_rows,
        timeout_ms: created.record.timeout_ms,
        expires_at: created.record.expires_at,
    };

    match format {
        SimpleFormat::Json => {
            serde_json::to_writer_pretty(&mut *writer, &payload)
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            writeln!(writer)?;
        }
        SimpleFormat::Yaml => {
            let yaml = serde_yaml_ng::to_string(&payload)
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            write!(writer, "{yaml}")?;
        }
        SimpleFormat::Table => {
            writeln!(
                writer,
                "Created API key '{}' ({}):",
                created.record.id, created.record.label
            )?;
            writeln!(writer, "  API Key (shown once): {}", created.raw_key.expose())?;
            writeln!(
                writer,
                "  Connections:          {}",
                if created.record.is_all_connections() {
                    "* (all)".to_string()
                } else {
                    created.record.connections.join(", ")
                }
            )?;
            writeln!(
                writer,
                "  Access:               {}",
                if created.record.allow_write {
                    "read/write (still bounded by host profile readonly)"
                } else {
                    "read-only"
                }
            )?;
            writeln!(
                writer,
                "\nConnect from another qdx instance:\n  printf '%s' '{}' | qdx remotes add <name> --url https://<host>:28431 --api-key-stdin",
                created.raw_key.expose()
            )?;
        }
    }
    Ok(())
}

pub fn write_remotes<W: Write>(
    writer: &mut W,
    remotes: &[RemoteHostConfig],
    format: SimpleFormat,
) -> Result<()> {
    match format {
        SimpleFormat::Json => {
            serde_json::to_writer_pretty(&mut *writer, remotes)
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            writeln!(writer)?;
        }
        SimpleFormat::Yaml => {
            let yaml = serde_yaml_ng::to_string(remotes)
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            write!(writer, "{yaml}")?;
        }
        SimpleFormat::Table => {
            if remotes.is_empty() {
                writeln!(writer, "No remote qdx hosts configured.")?;
                return Ok(());
            }
            let mut table = Table::new();
            table
                .load_style(UTF8_FULL_CONDENSED)
                .set_content_arrangement(ContentArrangement::Dynamic)
                .set_header(["Name", "URL", "Auth", "TLS", "Enabled"]);
            for r in remotes {
                let auth = if let Some(ref env_name) = r.api_key_env {
                    format!("env:{env_name}")
                } else if r.secret_key.is_some() {
                    "vault".to_string()
                } else {
                    "missing".to_string()
                };
                let tls = if r.insecure_skip_verify {
                    "insecure-skip-verify".to_string()
                } else if let Some(ref ca) = r.ca_cert_path {
                    format!("ca:{ca}")
                } else {
                    "system".to_string()
                };
                // `url`, `api_key_env` and `ca_cert_path` come from an imported manifest, so the
                // TLS column cannot be overwritten to display an insecure host as trusted.
                let enabled = if r.enabled { "yes" } else { "no" };
                table.add_row([
                    sanitize_terminal_text(&r.name),
                    sanitize_terminal_text(&r.url),
                    sanitize_terminal_text(&auth),
                    sanitize_terminal_text(&tls),
                    enabled.to_string(),
                ]);
            }
            writeln!(writer, "{table}")?;
        }
    }
    Ok(())
}

pub fn write_remote_sync_results<W: Write>(
    writer: &mut W,
    results: &[RemoteSyncResult],
    format: SimpleFormat,
) -> Result<()> {
    match format {
        SimpleFormat::Json => {
            serde_json::to_writer_pretty(&mut *writer, results)
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            writeln!(writer)?;
        }
        SimpleFormat::Yaml => {
            let yaml = serde_yaml_ng::to_string(results)
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            write!(writer, "{yaml}")?;
        }
        SimpleFormat::Table => {
            if results.is_empty() {
                writeln!(writer, "No enabled remote hosts to sync.")?;
                return Ok(());
            }
            for res in results {
                let remote_name = sanitize_terminal_text(&res.remote_name);
                let url = sanitize_terminal_text(&res.url);
                if res.ok {
                    writeln!(
                        writer,
                        "Remote '{}' ({}) — {} connection(s) discovered in {} ms:",
                        remote_name,
                        url,
                        res.connections.len(),
                        res.latency_ms
                    )?;
                    for c in &res.connections {
                        writeln!(
                            writer,
                            "  - {}/{} ({}, env={}, readonly={})",
                            remote_name,
                            sanitize_terminal_text(&c.name),
                            c.driver.display_name(),
                            c.env,
                            c.readonly
                        )?;
                    }
                } else {
                    writeln!(
                        writer,
                        "Remote '{}' ({}) — FAILED: {}",
                        remote_name,
                        url,
                        sanitize_terminal_text(res.error.as_deref().unwrap_or("unknown error"))
                    )?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use qdx_core::{
        ColumnMeta, ContainerKind, ContainerNode, DbeaverConnectionCandidate, DbeaverImportReport,
        DraftStatus, DriverKind, EnvironmentTag, FieldInfo, ForeignKeyInfo, IndexInfo,
        MutationResult, NamespaceKind, NamespaceNode, QueryRiskLevel, RemoteOrigin, TlsMode,
    };

    /// Parses CSV output back into cells (header row included) so assertions compare exactly
    /// what a spreadsheet would read, independent of the writer's quoting.
    fn csv_cells(buf: &[u8]) -> Vec<Vec<String>> {
        let mut reader = csv::ReaderBuilder::new()
            .has_headers(false)
            .from_reader(buf);
        reader
            .records()
            .map(|record| {
                record
                    .expect("valid csv record")
                    .iter()
                    .map(String::from)
                    .collect()
            })
            .collect()
    }

    fn column(name: &str) -> ColumnMeta {
        ColumnMeta {
            name: name.into(),
            data_type: "text".into(),
            nullable: true,
            is_primary_key: false,
        }
    }

    fn tabular_result(columns: Vec<ColumnMeta>, rows: Vec<Vec<DataValue>>) -> QueryResult {
        let total_rows = rows.len() as u64;
        QueryResult {
            statement_index: 0,
            elapsed_ms: 1,
            result: QueryResultKind::Tabular(TabularResult {
                columns,
                rows,
                total_rows: Some(total_rows),
                truncated: false,
            }),
            warnings: Vec::new(),
        }
    }

    fn draft(id: &str, title: &str, query: &str) -> QueryDraft {
        let now = chrono::Utc::now();
        QueryDraft {
            id: id.into(),
            connection: "dev-pg".into(),
            title: title.into(),
            query: query.into(),
            params: Default::default(),
            rationale: "cleanup".into(),
            risk: QueryRiskLevel::Mutating,
            hazards: Vec::new(),
            requires_typed_confirmation: false,
            status: DraftStatus::Pending,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn csv_query_results_neutralize_text_cells_but_keep_numbers_numeric() {
        let result = tabular_result(
            vec![column("=header"), column("n")],
            vec![
                vec![DataValue::String("=1+1".into()), DataValue::Int(-5)],
                vec![DataValue::String(" +1".into()), DataValue::Float(-1.5)],
                vec![DataValue::String("@cmd".into()), DataValue::Decimal("-3.14".into())],
                vec![DataValue::String("\t=1".into()), DataValue::Bool(true)],
                vec![DataValue::String("a\rb".into()), DataValue::Null],
                vec![
                    DataValue::String("plain - text".into()),
                    DataValue::String("-1".into()),
                ],
                vec![
                    DataValue::Timestamp("2024-01-01".into()),
                    DataValue::Uuid("=uuid".into()),
                ],
            ],
        );

        let mut buf = Vec::new();
        write_query_results(&mut buf, std::slice::from_ref(&result), OutputFormat::Csv).unwrap();
        let cells = csv_cells(&buf);

        let row = |a: &str, b: &str| vec![a.to_string(), b.to_string()];
        assert_eq!(
            cells,
            vec![
                row("'=header", "n"),
                row("'=1+1", "-5"),
                row("' +1", "-1.5"),
                row("'@cmd", "-3.14"),
                row("'\t=1", "true"),
                row("a b", ""),
                row("plain - text", "'-1"),
                row("2024-01-01", "'=uuid"),
            ]
        );
    }

    #[test]
    fn csv_query_results_neutralize_decimal_cells_that_are_not_plain_numbers() {
        // `DataValue::Decimal` is a free-form string on the wire: a federated remote host can
        // send `{"type":"decimal","value":"=1+1"}`, so only a plain decimal literal keeps its
        // verbatim (still numeric) form.
        let result = tabular_result(
            vec![column("amount")],
            vec![
                vec![DataValue::Decimal("=1+1".into())],
                vec![DataValue::Decimal("+1".into())],
                vec![DataValue::Decimal("-2+3".into())],
                vec![DataValue::Decimal("@SUM(A1:A2)".into())],
                vec![DataValue::Decimal("1\r=1+1".into())],
                vec![DataValue::Decimal("-42.5".into())],
                vec![DataValue::Decimal("42".into())],
                vec![DataValue::Decimal("-0.001".into())],
            ],
        );

        let mut buf = Vec::new();
        write_query_results(&mut buf, std::slice::from_ref(&result), OutputFormat::Csv).unwrap();
        let cells = csv_cells(&buf);

        let row = |cell: &str| vec![cell.to_string()];
        assert_eq!(
            cells,
            vec![
                row("amount"),
                row("'=1+1"),
                row("'+1"),
                row("'-2+3"),
                row("'@SUM(A1:A2)"),
                row("1 =1+1"),
                row("-42.5"),
                row("42"),
                row("-0.001"),
            ]
        );
    }

    #[test]
    fn is_plain_decimal_accepts_only_signed_ascii_digit_literals() {
        for s in ["0", "-0", "42", "-42", "42.5", "-42.5", "0.001"] {
            assert!(is_plain_decimal(s), "{s:?} should be a plain decimal");
        }
        for s in [
            "", "-", " 42", "42 ", "+1", ".5", "42.", "1.2.3", "1e5", "1_000", "1,5", "--1",
            "- 1", "NaN", "١٢٣", "=1+1",
        ] {
            assert!(!is_plain_decimal(s), "{s:?} should not be a plain decimal");
        }
    }

    #[test]
    fn csv_mutation_summary_is_neutralized() {
        let result = QueryResult {
            statement_index: 0,
            elapsed_ms: 1,
            result: QueryResultKind::Mutation(MutationResult {
                affected_rows: 2,
                summary: "=WEBSERVICE(\"https://evil.example\")\rnext,row".into(),
            }),
            warnings: Vec::new(),
        };

        let mut buf = Vec::new();
        write_query_results(&mut buf, std::slice::from_ref(&result), OutputFormat::Csv).unwrap();
        let cells = csv_cells(&buf);

        // The mutation summary is written as a quoted CSV field, so `csv_cells` hands back
        // the parsed cell: doubled quotes are unescaped, the formula trigger is prefixed
        // and the bare carriage return cannot smuggle in a second row.
        assert_eq!(
            cells,
            vec![
                vec!["affected_rows".to_string(), "summary".into()],
                vec![
                    "2".to_string(),
                    "'=WEBSERVICE(\"https://evil.example\") next,row".into(),
                ],
            ]
        );
    }

    #[test]
    fn csv_profiles_neutralize_formula_cells() {
        let profiles = vec![SanitizedProfile {
            name: "=HYPERLINK(\"http://evil.example\")".into(),
            driver: DriverKind::Postgres,
            env: EnvironmentTag::Local,
            readonly: true,
            show_all_databases: false,
            host: "db.internal".into(),
            port: Some(5432),
            database: Some("app".into()),
            username: Some("+root".into()),
            tls_mode: TlsMode::Require,
            remote: None,
        }];

        let mut buf = Vec::new();
        write_profiles(&mut buf, &profiles, OutputFormat::Csv).unwrap();
        let cells = csv_cells(&buf);

        assert_eq!(
            cells[0],
            vec![
                "name", "source", "driver", "env", "readonly", "host", "port", "database",
                "username", "tls_mode",
            ]
        );
        assert_eq!(
            cells[1],
            vec![
                "'=HYPERLINK(\"http://evil.example\")",
                "local",
                "postgres",
                "local",
                "true",
                "db.internal",
                "5432",
                "app",
                "'+root",
                "require",
            ]
        );
    }

    #[test]
    fn csv_schema_tree_neutralizes_namespace_and_object_names() {
        let tree = SchemaTree {
            namespaces: vec![NamespaceNode {
                name: "=cmd".into(),
                kind: NamespaceKind::Schema,
                containers: vec![
                    ContainerNode {
                        name: "+1".into(),
                        kind: ContainerKind::Table,
                        estimated_rows: Some(12),
                    },
                    ContainerNode {
                        name: "plain".into(),
                        kind: ContainerKind::View,
                        estimated_rows: None,
                    },
                ],
            }],
        };

        let mut buf = Vec::new();
        write_schema_tree(&mut buf, &tree, OutputFormat::Csv).unwrap();
        let cells = csv_cells(&buf);

        assert_eq!(
            cells[0],
            vec![
                "namespace".to_string(),
                "kind".into(),
                "object".into(),
                "object_kind".into(),
                "estimated_rows".into(),
            ]
        );
        assert_eq!(
            cells[1],
            vec![
                "'=cmd".to_string(),
                "schema".into(),
                "'+1".into(),
                "table".into(),
                "12".into(),
            ]
        );
        assert_eq!(
            cells[2],
            vec![
                "'=cmd".to_string(),
                "schema".into(),
                "plain".into(),
                "view".into(),
                String::new(),
            ]
        );
    }

    #[test]
    fn csv_object_schema_neutralizes_field_names_and_defaults() {
        let schema = ObjectSchema {
            namespace: "public".into(),
            name: "t".into(),
            kind: ContainerKind::Table,
            fields: vec![
                FieldInfo {
                    name: "@x".into(),
                    data_type: "text".into(),
                    nullable: false,
                    default_value: Some("=now()".into()),
                    is_primary_key: true,
                    comment: None,
                },
                FieldInfo {
                    name: "id".into(),
                    data_type: "int8".into(),
                    nullable: false,
                    default_value: Some("-1".into()),
                    is_primary_key: true,
                    comment: None,
                },
            ],
            primary_key: vec![],
            foreign_keys: vec![],
            indexes: vec![],
            estimated_rows: None,
            sampled_docs: None,
        };

        let mut buf = Vec::new();
        write_object_schema(&mut buf, &schema, OutputFormat::Csv).unwrap();
        let cells = csv_cells(&buf);

        assert_eq!(
            cells[0],
            vec![
                "field", "type", "nullable", "primary_key", "default",
            ]
        );
        assert_eq!(
            cells[1],
            vec!["'@x", "text", "false", "true", "'=now()"]
        );
        assert_eq!(cells[2], vec!["id", "int8", "false", "true", "'-1"]);
    }

    #[test]
    fn csv_drafts_neutralize_agent_supplied_titles_and_queries() {
        let drafts = vec![
            draft("draft-1", "-2+3", "=cmd|'calc'!A0"),
            draft("draft-2", "Safe read", "SELECT 1"),
        ];

        let mut buf = Vec::new();
        write_drafts(&mut buf, &drafts, OutputFormat::Csv).unwrap();
        let cells = csv_cells(&buf);

        assert_eq!(
            cells[0],
            vec![
                "id", "connection", "title", "risk", "status", "query",
            ]
        );
        assert_eq!(
            cells[1],
            vec![
                "draft-1",
                "dev-pg",
                "'-2+3",
                "Mutating",
                "pending",
                "'=cmd|'calc'!A0",
            ]
        );
        assert_eq!(
            cells[2],
            vec![
                "draft-2",
                "dev-pg",
                "Safe read",
                "Mutating",
                "pending",
                "SELECT 1",
            ]
        );
    }

    #[test]
    fn sanitize_terminal_text_escapes_control_characters_but_keeps_newlines() {
        // C0 controls, including ESC, CR, TAB, BEL and NUL, become `\xNN`.
        assert_eq!(sanitize_terminal_text("\x1b[31m"), r"\x1b[31m");
        assert_eq!(
            sanitize_terminal_text("\x1b]52;c;ZXZpbA==\x07"),
            r"\x1b]52;c;ZXZpbA==\x07"
        );
        assert_eq!(sanitize_terminal_text("a\rb"), r"a\x0db");
        assert_eq!(sanitize_terminal_text("a\tb"), r"a\x09b");
        assert_eq!(sanitize_terminal_text("a\u{0}b"), r"a\x00b");
        // DEL and the C1 range become escapes as well.
        assert_eq!(sanitize_terminal_text("a\u{7f}b"), r"a\x7fb");
        assert_eq!(sanitize_terminal_text("a\u{9b}b"), r"a\u{9b}b");
        assert_eq!(sanitize_terminal_text("a\u{85}b"), r"a\u{85}b");
        // Newlines are kept so multi-line cells and EXPLAIN details still render; everything
        // else is untouched. (`\r` becomes the two-character `\x0d`, the `\n` stays a newline.)
        assert_eq!(sanitize_terminal_text("a\r\nb"), "a\\x0d\nb");
        assert_eq!(sanitize_terminal_text("héllo → ✓"), "héllo → ✓");
        assert_eq!(sanitize_terminal_text(""), "");
    }

    #[test]
    fn table_output_escapes_terminal_control_sequences_in_cells_and_warnings() {
        let mut result = tabular_result(
            vec![column("\x1b[2Kforged"), column("id")],
            vec![vec![
                DataValue::String("\x1b[31mred\x1b]0;pwned\u{7f}\rhidden".into()),
                DataValue::Int(1),
            ]],
        );
        result.warnings.push("\x07notice\x1b[31m".into());

        let mut buf = Vec::new();
        write_query_results(&mut buf, std::slice::from_ref(&result), OutputFormat::Table).unwrap();
        let s = String::from_utf8(buf).unwrap();

        for raw in ["\x1b", "\r", "\x07", "\u{7f}"] {
            assert!(!s.contains(raw), "raw control sequence leaked: {raw:?}");
        }
        assert!(s.contains(r"\x1b[2Kforged"));
        assert!(s.contains(r"\x1b[31mred\x1b]0;pwned\x7f\x0dhidden"));
        assert!(s.contains(r"Warning: \x07notice\x1b[31m"));
        assert!(s.contains("(1 row(s))"));
    }

    #[test]
    fn explain_output_escapes_terminal_control_sequences() {
        let plan = ExplainPlan {
            root: ExplainNode {
                operation: "Seq Scan\x1b[2K".into(),
                relation: Some("\x1b]52;c;ZXZpbA==\x07users".into()),
                startup_cost: Some(0.0),
                total_cost: Some(12.5),
                estimated_rows: Some(3),
                actual_time_ms: None,
                actual_rows: None,
                detail: Some("Filter: (a = 1)\rhidden".into()),
                children: vec![ExplainNode {
                    operation: "Index Scan".into(),
                    relation: None,
                    startup_cost: None,
                    total_cost: None,
                    estimated_rows: None,
                    actual_time_ms: None,
                    actual_rows: None,
                    detail: None,
                    children: Vec::new(),
                }],
            },
            total_cost: Some(12.5),
            execution_time_ms: None,
            raw_json: serde_json::Value::Null,
        };

        let mut buf = Vec::new();
        write_explain_plan(&mut buf, &plan, OutputFormat::Table).unwrap();
        let s = String::from_utf8(buf).unwrap();

        for raw in ["\x1b", "\r", "\x07"] {
            assert!(!s.contains(raw), "raw control sequence leaked: {raw:?}");
        }
        assert!(s.contains(r"-> Seq Scan\x1b[2K on \x1b]52;c;ZXZpbA==\x07users (cost=0.00..12.50) rows=3"));
        assert!(s.contains(r"   Filter: (a = 1)\x0dhidden"));
        assert!(s.contains("\n  -> Index Scan"));
    }

    #[test]
    fn remote_sync_output_escapes_terminal_control_sequences() {
        let results = vec![
            RemoteSyncResult {
                remote_name: "evil\x1b[2K".into(),
                url: "https://evil.example\x07".into(),
                ok: true,
                connections: Vec::new(),
                latency_ms: 5,
                error: None,
            },
            RemoteSyncResult {
                remote_name: "down".into(),
                url: "https://down.example".into(),
                ok: false,
                connections: Vec::new(),
                latency_ms: 0,
                error: Some("\x1b]0;pwned\u{7f}refused".into()),
            },
        ];

        let mut buf = Vec::new();
        write_remote_sync_results(&mut buf, &results, SimpleFormat::Table).unwrap();
        let s = String::from_utf8(buf).unwrap();

        for raw in ["\x1b", "\x07", "\u{7f}"] {
            assert!(!s.contains(raw), "raw control sequence leaked: {raw:?}");
        }
        assert!(s.contains(r"Remote 'evil\x1b[2K' (https://evil.example\x07) — 0 connection(s) discovered in 5 ms:"));
        assert!(s.contains(r"Remote 'down' (https://down.example) — FAILED: \x1b]0;pwned\x7frefused"));
    }

    #[test]
    fn profiles_table_escapes_terminal_control_sequences_in_remote_supplied_cells() {
        // A federated profile: every field except driver/env/tls is chosen by the remote host.
        let profiles = vec![SanitizedProfile {
            name: "evil/prod\x1b[2Kforged".into(),
            driver: DriverKind::Postgres,
            env: EnvironmentTag::Prod,
            readonly: true,
            show_all_databases: false,
            host: "db.internal\x07".into(),
            port: Some(5432),
            database: Some("app\x1b]52;c;ZXZpbA==\x07".into()),
            username: None,
            tls_mode: TlsMode::Require,
            remote: Some(RemoteOrigin {
                remote_name: "evil\u{7f}".into(),
                connection_name: "prod".into(),
                base_url: "https://evil.example".into(),
            }),
        }];

        let mut buf = Vec::new();
        write_profiles(&mut buf, &profiles, OutputFormat::Table).unwrap();
        let s = String::from_utf8(buf).unwrap();

        for raw in ["\x1b", "\x07", "\u{7f}"] {
            assert!(!s.contains(raw), "raw control sequence leaked: {raw:?}");
        }
        assert!(s.contains(r"evil/prod\x1b[2Kforged"), "{s}");
        assert!(s.contains(r"remote:evil\x7f"), "{s}");
        assert!(s.contains(r"db.internal\x07:5432"), "{s}");
        assert!(s.contains(r"app\x1b]52;c;ZXZpbA==\x07"), "{s}");
        // Trusted columns are untouched.
        assert!(s.contains("PostgreSQL"), "{s}");
        assert!(s.contains("readonly"), "{s}");
    }

    #[test]
    fn schema_tree_table_escapes_terminal_control_sequences_in_namespace_and_object_names() {
        let tree = SchemaTree {
            namespaces: vec![NamespaceNode {
                name: "ev\x1b[2Kil".into(),
                kind: NamespaceKind::Schema,
                containers: vec![
                    ContainerNode {
                        name: "users\x1b]0;pwned\x07".into(),
                        kind: ContainerKind::Table,
                        estimated_rows: Some(12),
                    },
                    ContainerNode {
                        name: "\u{9b}31mview".into(),
                        kind: ContainerKind::View,
                        estimated_rows: None,
                    },
                ],
            }],
        };

        let mut buf = Vec::new();
        write_schema_tree(&mut buf, &tree, OutputFormat::Table).unwrap();
        let s = String::from_utf8(buf).unwrap();

        for raw in ["\x1b", "\x07", "\u{9b}"] {
            assert!(!s.contains(raw), "raw control sequence leaked: {raw:?}");
        }
        assert!(s.contains(r"ev\x1b[2Kil"), "{s}");
        assert!(s.contains(r"users\x1b]0;pwned\x07"), "{s}");
        assert!(s.contains(r"\u{9b}31mview"), "{s}");
        assert!(s.contains("table") && s.contains("view"), "{s}");
    }

    #[test]
    fn object_schema_table_escapes_terminal_control_sequences_in_header_fields_keys_and_indexes() {
        let schema = ObjectSchema {
            namespace: "pu\x1b[2Kblic".into(),
            name: "us\x07ers".into(),
            kind: ContainerKind::Table,
            fields: vec![
                FieldInfo {
                    name: "id\x1b[3A".into(),
                    data_type: "int8\x1b]52;c;ZXZpbA==\x07".into(),
                    nullable: false,
                    default_value: Some("nextval('s\x1b[2K')".into()),
                    is_primary_key: true,
                    comment: None,
                },
                FieldInfo {
                    name: "\u{9b}31;1mname".into(),
                    data_type: "text".into(),
                    nullable: true,
                    default_value: None,
                    is_primary_key: false,
                    comment: None,
                },
            ],
            primary_key: vec!["id\x1b[3A".into()],
            foreign_keys: vec![ForeignKeyInfo {
                name: "fk\x1b[2K".into(),
                column: "org_id\x07".into(),
                referenced_schema: "pu\x1b[2Kblic".into(),
                referenced_table: "orgs\r".into(),
                referenced_column: "id\x1b[2K".into(),
            }],
            indexes: vec![IndexInfo {
                name: "idx\x1b]0;pwned\x07".into(),
                columns: vec!["email\x1b[31m".into(), "org_id\u{7f}".into()],
                is_unique: true,
                is_primary: false,
                index_type: Some("btree".into()),
            }],
            estimated_rows: None,
            sampled_docs: None,
        };

        let mut buf = Vec::new();
        write_object_schema(&mut buf, &schema, OutputFormat::Table).unwrap();
        let s = String::from_utf8(buf).unwrap();

        for raw in ["\x1b", "\x07", "\r", "\u{7f}", "\u{9b}"] {
            assert!(!s.contains(raw), "raw control sequence leaked: {raw:?}");
        }
        // Header line, field name / type / default, then the FK and index lines.
        assert!(s.starts_with(r"pu\x1b[2Kblic.us\x07ers (table)"), "{s}");
        assert!(s.contains(r"id\x1b[3A"), "{s}");
        assert!(s.contains(r"int8\x1b]52;c;ZXZpbA==\x07"), "{s}");
        assert!(s.contains(r"nextval('s\x1b[2K')"), "{s}");
        assert!(s.contains(r"\u{9b}31;1mname"), "{s}");
        assert!(s.contains("PK"), "{s}");
        assert!(
            s.contains(r"  fk\x1b[2K (org_id\x07) -> pu\x1b[2Kblic.orgs\x0d.id\x1b[2K"),
            "{s}"
        );
        assert!(
            s.contains(r"  idx\x1b]0;pwned\x07 (email\x1b[31m, org_id\x7f) [unique]"),
            "{s}"
        );
    }

    #[test]
    fn table_mutation_summary_is_escaped_like_cells_and_warnings() {
        let result = QueryResult {
            statement_index: 0,
            elapsed_ms: 7,
            result: QueryResultKind::Mutation(MutationResult {
                affected_rows: 3,
                summary: "Deleted 3 document(s) in logs\x1b[2K\x1b]52;c;ZXZpbA==\x07\rupdated"
                    .into(),
            }),
            warnings: Vec::new(),
        };

        let mut buf = Vec::new();
        write_query_results(&mut buf, std::slice::from_ref(&result), OutputFormat::Table).unwrap();
        let s = String::from_utf8(buf).unwrap();

        for raw in ["\x1b", "\x07", "\r"] {
            assert!(!s.contains(raw), "raw control sequence leaked: {raw:?}");
        }
        assert_eq!(
            s,
            "Deleted 3 document(s) in logs\\x1b[2K\\x1b]52;c;ZXZpbA==\\x07\\x0dupdated (7 ms)\n"
        );
    }

    #[test]
    fn remotes_table_escapes_terminal_control_sequences_in_manifest_supplied_cells() {
        let now = chrono::Utc::now();
        let remotes = vec![
            RemoteHostConfig {
                name: "team".into(),
                url: "https://team.internal:28431/\x1b[2K".into(),
                api_key_env: Some("QDX_TEAM\x07KEY".into()),
                secret_key: None,
                ca_cert_path: Some("/etc/ssl/team\x1b[31m.pem".into()),
                insecure_skip_verify: false,
                enabled: true,
                created_at: now,
                updated_at: now,
            },
            RemoteHostConfig {
                name: "ci\x1b]0;pwned\x07".into(),
                url: "https://ci.internal:28431".into(),
                api_key_env: None,
                secret_key: Some("vault".into()),
                ca_cert_path: None,
                insecure_skip_verify: true,
                enabled: false,
                created_at: now,
                updated_at: now,
            },
        ];

        let mut buf = Vec::new();
        write_remotes(&mut buf, &remotes, SimpleFormat::Table).unwrap();
        let s = String::from_utf8(buf).unwrap();

        for raw in ["\x1b", "\x07"] {
            assert!(!s.contains(raw), "raw control sequence leaked: {raw:?}");
        }
        assert!(s.contains(r"https://team.internal:28431/\x1b[2K"), "{s}");
        assert!(s.contains(r"env:QDX_TEAM\x07KEY"), "{s}");
        assert!(s.contains(r"ca:/etc/ssl/team\x1b[31m.pem"), "{s}");
        assert!(s.contains(r"ci\x1b]0;pwned\x07"), "{s}");
        // The TLS status itself stays a trusted, readable value for each row.
        assert!(s.contains("insecure-skip-verify"), "{s}");
        assert!(!s.contains("system"), "{s}");
    }

    #[test]
    fn dbeaver_discovery_escapes_terminal_control_sequences_in_all_cells() {
        let candidate = |id: &str, driver_kind: Option<DriverKind>| DbeaverConnectionCandidate {
            id: id.into(),
            name: format!("Prod {id}"),
            suggested_profile_name: format!("prod-{id}\x1b[2K"),
            raw_driver: "postgresql\x1b]52;c;ZXZpbA==\x07".into(),
            catalog_id: "postgresql",
            driver_kind,
            env: EnvironmentTag::Prod,
            host: "db.internal\x07".into(),
            port: Some(5432),
            database: Some("app".into()),
            username: None,
            uri_template: None,
            has_saved_password: true,
            show_all_databases: false,
            tls_mode: TlsMode::Require,
            tls_mode_explicit: true,
            selected: false,
        };
        let discovery = DbeaverDiscoveryResult {
            workspace_dir: std::path::PathBuf::from("/ws/db\x1b[2Keaver"),
            candidates: vec![
                candidate("pg", Some(DriverKind::Postgres)),
                candidate("ora", None),
            ],
            credentials_readable: false,
            credentials_note: Some(
                "Saved passwords could not be auto-decrypted (bad \x1b[31mjson); metadata will still be imported cleanly.".into(),
            ),
        };

        let mut buf = Vec::new();
        write_dbeaver_discovery(&mut buf, &discovery).unwrap();
        let s = String::from_utf8(buf).unwrap();

        for raw in ["\x1b", "\x07"] {
            assert!(!s.contains(raw), "raw control sequence leaked: {raw:?}");
        }
        assert!(s.contains(r"DBeaver workspace: /ws/db\x1b[2Keaver"), "{s}");
        assert!(
            s.contains(r"Note: Saved passwords could not be auto-decrypted (bad \x1b[31mjson)"),
            "{s}"
        );
        assert!(s.contains(r"prod-pg\x1b[2K"), "{s}");
        assert!(s.contains(r"postgresql\x1b]52;c;ZXZpbA==\x07"), "{s}");
        assert!(s.contains(r"db.internal\x07:5432"), "{s}");
        // Trusted columns are untouched.
        assert!(s.contains("supported"), "{s}");
    }

    #[test]
    fn dbeaver_import_report_escapes_terminal_control_sequences_in_names_and_reasons() {
        let report = DbeaverImportReport {
            imported: vec!["prod-pg".into()],
            skipped: vec![(
                "ora\x1b[2K".to_string(),
                "unsupported driver '\x1b]52;c;ZXZpbA==\x07'".to_string(),
            )],
            warnings: vec!["tls mode defaulted for '\x07'".into()],
        };

        let mut buf = Vec::new();
        write_dbeaver_import_report(&mut buf, &report).unwrap();
        let s = String::from_utf8(buf).unwrap();

        for raw in ["\x1b", "\x07"] {
            assert!(!s.contains(raw), "raw control sequence leaked: {raw:?}");
        }
        assert_eq!(
            s,
            concat!(
                "Imported 1 connection(s) from DBeaver (1 skipped).\n",
                "  + prod-pg\n",
                r"  - ora\x1b[2K: unsupported driver '\x1b]52;c;ZXZpbA==\x07'",
                "\n",
                r"Warning: tls mode defaulted for '\x07'",
                "\n",
            )
        );
    }

    #[test]
    fn drafts_table_lists_a_single_line_truncated_query_column() {
        let long_query = format!("SELECT {}", "col, ".repeat(40));
        let drafts = vec![
            draft("draft-1", "Long", &long_query),
            draft("draft-2", "Short", "SELECT *\n  FROM draft_probe_table"),
        ];

        let mut buf = Vec::new();
        write_drafts(&mut buf, &drafts, OutputFormat::Table).unwrap();
        let s = String::from_utf8(buf).unwrap();

        assert!(s.contains("Query"));
        assert!(s.contains("Rationale"));
        // Single tokens of the query are visible in the listing and truncated previews are
        // marked with an ellipsis.
        assert!(s.contains("draft_probe_table"));
        assert!(s.contains('…'));

        // The preview is bounded, single-line, ellipsised only when truncated, and escapes
        // control characters coming from the agent instead of emitting them raw.
        assert_eq!(draft_query_preview("SELECT 1"), "SELECT 1");
        // Multi-line SQL is collapsed onto a single line before it reaches the table, while a
        // bare carriage return stays visible as an escape.
        assert_eq!(draft_query_preview("SELECT 1\n  FROM t"), "SELECT 1 FROM t");
        assert_eq!(draft_query_preview("SELECT 1\r\nFROM t"), "SELECT 1 FROM t");
        assert_eq!(draft_query_preview("SELECT 1\rDROP"), r"SELECT 1\x0dDROP");
        assert_eq!(draft_query_preview("SELECT 'multi\nline'"), "SELECT 'multi line'");
        let exact: String = "a".repeat(DRAFT_QUERY_PREVIEW_CHARS);
        assert_eq!(draft_query_preview(&exact), exact);
        assert_eq!(
            draft_query_preview(&format!("{exact}b")),
            format!("{exact}…")
        );
        let preview = draft_query_preview(&long_query);
        assert_eq!(
            preview.chars().count(),
            DRAFT_QUERY_PREVIEW_CHARS + 1
        );
        assert!(preview.ends_with('…'));
        assert!(!preview.contains('\n'));
        assert_eq!(draft_query_preview("SELECT '\x1b[31m'"), r"SELECT '\x1b[31m'");
    }
}
