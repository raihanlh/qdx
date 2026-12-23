use std::borrow::Cow;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::error::{QdxError, Result};
use crate::model::{ColumnMeta, DataValue, QueryResult, TabularResult};

/// Supported output file formats for result export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ExportFormat {
    #[default]
    Csv,
    Html,
    Json,
    JsonLines,
    Markdown,
    Tsv,
    Sql,
}

impl ExportFormat {
    #[must_use]
    pub fn all() -> &'static [Self] {
        &[
            Self::Csv,
            Self::Html,
            Self::Json,
            Self::JsonLines,
            Self::Markdown,
            Self::Tsv,
            Self::Sql,
        ]
    }

    #[must_use]
    pub fn id(&self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Html => "html",
            Self::Json => "json",
            Self::JsonLines => "jsonl",
            Self::Markdown => "md",
            Self::Tsv => "tsv",
            Self::Sql => "sql",
        }
    }

    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Csv => "CSV",
            Self::Html => "HTML",
            Self::Json => "JSON",
            Self::JsonLines => "JSONL",
            Self::Markdown => "Markdown",
            Self::Tsv => "TSV",
            Self::Sql => "SQL",
        }
    }

    #[must_use]
    pub fn extension(&self) -> &'static str {
        self.id()
    }

    #[must_use]
    pub fn description(&self) -> &'static str {
        match self {
            Self::Csv => "Standard comma-separated values for Excel, Sheets, and data tools.",
            Self::Html => "Clean styled HTML table ready for browsers, reports, or email.",
            Self::Json => "Array of JSON objects preserving nested structures and types.",
            Self::JsonLines => "Newline-delimited JSON objects for logs, pipelines, and streaming.",
            Self::Markdown => "GitHub-flavored Markdown table ready to paste into docs or PRs.",
            Self::Tsv => "Tab-separated values ideal for spreadsheets and copy-pasting.",
            Self::Sql => {
                "Executable SQL INSERT statements with safe identifier and literal quoting."
            }
        }
    }
}

/// Field delimiter used when exporting CSV.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CsvDelimiter {
    #[default]
    Comma,
    Semicolon,
    Pipe,
    Tab,
}

impl CsvDelimiter {
    #[must_use]
    pub fn as_byte(&self) -> u8 {
        match self {
            Self::Comma => b',',
            Self::Semicolon => b';',
            Self::Pipe => b'|',
            Self::Tab => b'\t',
        }
    }

    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Comma => "Comma (,)",
            Self::Semicolon => "Semicolon (;)",
            Self::Pipe => "Pipe (|)",
            Self::Tab => "Tab",
        }
    }
}

/// Quoting rule for delimited text exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CsvQuoteStyle {
    #[default]
    Necessary,
    Always,
}

/// Line ending style for exported text files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LineEnding {
    #[default]
    Lf,
    Crlf,
}

impl LineEnding {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Lf => "\n",
            Self::Crlf => "\r\n",
        }
    }
}

/// How NULL cell values are rendered in text/table formats (CSV, TSV, HTML, Markdown).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum NullRepresentation {
    #[default]
    Empty,
    UpperNull,
    LowerNull,
    Dash,
}

impl NullRepresentation {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Empty => "",
            Self::UpperNull => "NULL",
            Self::LowerNull => "null",
            Self::Dash => "-",
        }
    }

    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Empty => "Empty",
            Self::UpperNull => "NULL",
            Self::LowerNull => "null",
            Self::Dash => "-",
        }
    }
}

/// Customizable options controlling how query results are exported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportOptions {
    pub format: ExportFormat,
    pub include_headers: bool,
    pub delimiter: CsvDelimiter,
    pub quote_style: CsvQuoteStyle,
    pub include_bom: bool,
    pub line_ending: LineEnding,
    pub null_repr: NullRepresentation,
    pub pretty_json: bool,
    pub html_standalone: bool,
    pub html_title: String,
    pub sql_table_name: String,
    pub sql_batch_size: usize,
    pub selected_columns: Option<Vec<usize>>,
    pub max_rows: Option<usize>,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            format: ExportFormat::Csv,
            include_headers: true,
            delimiter: CsvDelimiter::Comma,
            quote_style: CsvQuoteStyle::Necessary,
            include_bom: false,
            line_ending: LineEnding::Lf,
            null_repr: NullRepresentation::Empty,
            pretty_json: true,
            html_standalone: true,
            html_title: String::new(),
            sql_table_name: "export_table".to_string(),
            sql_batch_size: 1,
            selected_columns: None,
            max_rows: None,
        }
    }
}

impl ExportOptions {
    /// Returns `true` when any setting inside the Advanced menu differs from default.
    #[must_use]
    pub fn has_advanced_overrides(&self, total_columns: usize) -> bool {
        let filtered_cols = self
            .selected_columns
            .as_ref()
            .is_some_and(|cols| cols.len() != total_columns);
        let csv_overrides = self.format == ExportFormat::Csv
            && (self.delimiter != CsvDelimiter::Comma
                || self.quote_style != CsvQuoteStyle::Necessary
                || self.include_bom);
        let html_title_override =
            self.format == ExportFormat::Html && !self.html_title.trim().is_empty();
        let sql_batch_override = self.format == ExportFormat::Sql && self.sql_batch_size != 1;
        filtered_cols
            || csv_overrides
            || html_title_override
            || sql_batch_override
            || self.line_ending != LineEnding::Lf
            || self.null_repr != NullRepresentation::Empty
            || self.max_rows.is_some()
    }
}

/// Metadata summary returned after writing an exported file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportFileSummary {
    pub path: PathBuf,
    pub bytes_written: usize,
    pub rows_exported: usize,
    pub columns_exported: usize,
}

/// Replaces unsafe path characters in a suggested export file stem.
#[must_use]
pub fn sanitize_export_filename(name: &str) -> String {
    let cleaned: String = name
        .trim()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(['.', '_']);
    if trimmed.is_empty() {
        "export".to_string()
    } else {
        trimmed.to_string()
    }
}

struct ProjectedTabular<'a> {
    columns: Vec<&'a ColumnMeta>,
    rows: Vec<Vec<&'a DataValue>>,
}

fn project_tabular<'a>(
    tab: &'a TabularResult,
    options: &ExportOptions,
) -> Result<ProjectedTabular<'a>> {
    let col_indices: Vec<usize> = match &options.selected_columns {
        Some(indices) => {
            let valid: Vec<usize> = indices
                .iter()
                .copied()
                .filter(|ix| *ix < tab.columns.len())
                .collect();
            if valid.is_empty() && !tab.columns.is_empty() {
                return Err(QdxError::Config(
                    "Select at least one column to export".into(),
                ));
            }
            valid
        }
        None => (0..tab.columns.len()).collect(),
    };

    let columns: Vec<&ColumnMeta> = col_indices.iter().map(|ix| &tab.columns[*ix]).collect();
    let limit = options.max_rows.unwrap_or(tab.rows.len());
    let rows: Vec<Vec<&DataValue>> = tab
        .rows
        .iter()
        .take(limit)
        .map(|row| {
            col_indices
                .iter()
                .map(|ix| row.get(*ix).unwrap_or(&DataValue::Null))
                .collect()
        })
        .collect();

    Ok(ProjectedTabular { columns, rows })
}

fn format_cell_text(value: &DataValue, null_repr: NullRepresentation) -> String {
    if value.is_null() {
        null_repr.as_str().to_string()
    } else {
        value.to_display_string()
    }
}

/// Returns `true` when a spreadsheet would evaluate `value` as a formula: it starts with a
/// tab or carriage return, or its first non-whitespace character is `=`, `+`, `-` or `@`.
fn leads_with_formula_trigger(value: &str) -> bool {
    match value.chars().next() {
        Some('\t' | '\r') => true,
        _ => value
            .chars()
            .find(|ch| !ch.is_ascii_whitespace())
            .is_some_and(|ch| matches!(ch, '=' | '+' | '-' | '@')),
    }
}

/// Returns `true` when `value` contains a carriage return that is not part of a `\r\n` pair.
fn has_bare_carriage_return(value: &str) -> bool {
    value
        .match_indices('\r')
        .any(|(idx, _)| !value[idx + 1..].starts_with('\n'))
}

/// Neutralises spreadsheet formula injection and row smuggling in a CSV/TSV cell.
///
/// Cells whose first non-whitespace character is `=`, `+`, `-` or `@` (or that start with a
/// tab or carriage return) are prefixed with an apostrophe so Excel, Sheets and LibreOffice
/// treat them as literal text. Bare carriage returns, which the delimited writer does not
/// quote, are replaced with a space so a cell cannot smuggle in an extra spreadsheet row;
/// `\r\n` pairs are kept. The input is returned unchanged (borrowed) when nothing needs
/// neutralising.
#[must_use]
pub fn neutralize_spreadsheet_cell(value: &str) -> Cow<'_, str> {
    let needs_prefix = leads_with_formula_trigger(value);
    if !needs_prefix && !has_bare_carriage_return(value) {
        return Cow::Borrowed(value);
    }

    let mut out = String::with_capacity(value.len() + 1);
    if needs_prefix {
        out.push('\'');
    }
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' && chars.peek() != Some(&'\n') {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    Cow::Owned(out)
}

/// Returns `true` when `s` is a strict plain decimal number: an optional leading `-`, one or
/// more ASCII digits, and an optional `.` followed by one or more ASCII digits, nothing else.
fn is_plain_decimal(s: &str) -> bool {
    fn all_ascii_digits(part: &str) -> bool {
        !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())
    }

    let body = s.strip_prefix('-').unwrap_or(s);
    match body.split_once('.') {
        Some((int_part, frac_part)) => all_ascii_digits(int_part) && all_ascii_digits(frac_part),
        None => all_ascii_digits(body),
    }
}

/// Renders a CSV/TSV data cell. Text-like values are neutralised against spreadsheet
/// formulas; NULLs, booleans, numbers, binary blobs and JSON are rendered verbatim because
/// their display form is fixed (so negative numbers and the `-` NULL marker stay numeric).
/// A `Decimal` carries a driver-supplied string, so it is only rendered verbatim when it is
/// a strict plain decimal number; anything else is neutralised like text.
fn format_delimited_cell(value: &DataValue, null_repr: NullRepresentation) -> Cow<'_, str> {
    match value {
        DataValue::String(s)
        | DataValue::Timestamp(s)
        | DataValue::Uuid(s)
        | DataValue::ObjectId(s) => neutralize_spreadsheet_cell(s),
        DataValue::Decimal(s) if !is_plain_decimal(s) => neutralize_spreadsheet_cell(s),
        _ => Cow::Owned(format_cell_text(value, null_repr)),
    }
}

/// Writes one CSV/TSV record, neutralising every cell against spreadsheet formula injection.
fn write_delimited_record<W: std::io::Write>(
    writer: &mut csv::Writer<W>,
    cells: &[Cow<'_, str>],
) -> Result<()> {
    let record: Vec<&str> = cells.iter().map(|cell| cell.as_ref()).collect();
    writer
        .write_record(&record)
        .map_err(|e| QdxError::Io(std::io::Error::other(e.to_string())))
}

fn format_delimited(
    projected: &ProjectedTabular<'_>,
    delimiter: u8,
    options: &ExportOptions,
) -> Result<String> {
    let mut buf = Vec::new();
    let terminator = match options.line_ending {
        LineEnding::Lf => csv::Terminator::Any(b'\n'),
        LineEnding::Crlf => csv::Terminator::CRLF,
    };
    let quote_style = match options.quote_style {
        CsvQuoteStyle::Necessary => csv::QuoteStyle::Necessary,
        CsvQuoteStyle::Always => csv::QuoteStyle::Always,
    };
    {
        let mut writer = csv::WriterBuilder::new()
            .delimiter(delimiter)
            .quote_style(quote_style)
            .terminator(terminator)
            .from_writer(&mut buf);
        if options.include_headers {
            let headers: Vec<Cow<'_, str>> = projected
                .columns
                .iter()
                .map(|c| neutralize_spreadsheet_cell(&c.name))
                .collect();
            write_delimited_record(&mut writer, &headers)?;
        }
        for row in &projected.rows {
            let cells: Vec<Cow<'_, str>> = row
                .iter()
                .map(|cell| format_delimited_cell(cell, options.null_repr))
                .collect();
            write_delimited_record(&mut writer, &cells)?;
        }
        writer.flush()?;
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn format_json(projected: &ProjectedTabular<'_>, options: &ExportOptions) -> Result<String> {
    let items: Vec<Value> = projected
        .rows
        .iter()
        .map(|row| {
            let mut obj = Map::new();
            for (col, cell) in projected.columns.iter().zip(row.iter()) {
                obj.insert(col.name.clone(), cell.to_json_value());
            }
            Value::Object(obj)
        })
        .collect();

    let mut out = match options.format {
        ExportFormat::Json => {
            if options.pretty_json {
                serde_json::to_string_pretty(&items)
                    .map_err(|e| QdxError::Serialization(e.to_string()))?
            } else {
                serde_json::to_string(&items).map_err(|e| QdxError::Serialization(e.to_string()))?
            }
        }
        ExportFormat::JsonLines => {
            let lines: Vec<String> = items
                .iter()
                .map(serde_json::to_string)
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| QdxError::Serialization(e.to_string()))?;
            lines.join(options.line_ending.as_str())
        }
        _ => unreachable!(),
    };
    if options.line_ending == LineEnding::Crlf && options.format == ExportFormat::Json {
        out = out.replace('\n', "\r\n");
    }
    Ok(out)
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn format_html(projected: &ProjectedTabular<'_>, options: &ExportOptions) -> String {
    let le = options.line_ending.as_str();
    let mut table = String::new();
    let _ = write!(table, "<table>{le}");
    if options.include_headers {
        let _ = write!(table, "  <thead>{le}    <tr>");
        for col in &projected.columns {
            let _ = write!(table, "<th>{}</th>", escape_html(&col.name));
        }
        let _ = write!(table, "</tr>{le}  </thead>{le}");
    }
    let _ = write!(table, "  <tbody>{le}");
    for row in &projected.rows {
        let _ = write!(table, "    <tr>");
        for cell in row {
            let text = format_cell_text(cell, options.null_repr);
            if cell.is_null() {
                let _ = write!(table, "<td class=\"null\">{}</td>", escape_html(&text));
            } else {
                let _ = write!(table, "<td>{}</td>", escape_html(&text));
            }
        }
        let _ = write!(table, "</tr>{le}");
    }
    let _ = write!(table, "  </tbody>{le}</table>");

    if !options.html_standalone {
        return table;
    }

    let title = if options.html_title.trim().is_empty() {
        "qdx Export"
    } else {
        options.html_title.trim()
    };
    let escaped_title = escape_html(title);

    [
        "<!DOCTYPE html>".to_string(),
        "<html lang=\"en\">".to_string(),
        "<head>".to_string(),
        "  <meta charset=\"utf-8\">".to_string(),
        "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">".to_string(),
        format!("  <title>{escaped_title}</title>"),
        "  <style>".to_string(),
        "    body { font-family: system-ui, -apple-system, sans-serif; margin: 24px; color: #18181b; background: #ffffff; }".to_string(),
        "    h1 { font-size: 1.125rem; font-weight: 600; margin: 0 0 6px; }".to_string(),
        "    .meta { font-size: 0.8125rem; color: #71717a; margin: 0 0 16px; }".to_string(),
        "    .wrap { overflow-x: auto; border: 1px solid #e4e4e7; border-radius: 8px; }".to_string(),
        "    table { width: 100%; border-collapse: collapse; font-size: 0.875rem; }".to_string(),
        "    th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid #e4e4e7; white-space: nowrap; }".to_string(),
        "    th { background: #f4f4f5; font-weight: 600; color: #27272a; }".to_string(),
        "    tr:last-child td { border-bottom: none; }".to_string(),
        "    tr:hover td { background: #fafafa; }".to_string(),
        "    td.null { color: #a1a1aa; font-style: italic; }".to_string(),
        "  </style>".to_string(),
        "</head>".to_string(),
        "<body>".to_string(),
        format!("  <h1>{escaped_title}</h1>"),
        format!(
            "  <p class=\"meta\">{} rows · {} columns</p>",
            projected.rows.len(),
            projected.columns.len()
        ),
        format!("  <div class=\"wrap\">{le}{table}{le}  </div>"),
        "</body>".to_string(),
        "</html>".to_string(),
    ]
    .join(le)
}

/// Escapes a Markdown table cell so database text renders as literal content instead of
/// markup. `&` is escaped first so the entities introduced for `<` and `>` are not
/// double-escaped; backslashes are escaped before any backslash escape is introduced; a lone
/// carriage return becomes `<br>` once `\r\n` pairs are handled. The link and image characters
/// (`!`, `[`, `]`, `(`, `)`) are escaped so database text can never form a `[text](url)` link
/// or an `![alt](url)` image that a viewer's renderer would follow or fetch.
fn escape_markdown_cell(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('!', "\\!")
        .replace('[', "\\[")
        .replace(']', "\\]")
        .replace('(', "\\(")
        .replace(')', "\\)")
        .replace("\r\n", "<br>")
        .replace('\r', "<br>")
        .replace('\n', "<br>")
}

fn format_markdown(projected: &ProjectedTabular<'_>, options: &ExportOptions) -> String {
    let le = options.line_ending.as_str();
    let mut lines = Vec::new();
    if options.include_headers {
        let headers: Vec<String> = projected
            .columns
            .iter()
            .map(|c| escape_markdown_cell(&c.name))
            .collect();
        lines.push(format!("| {} |", headers.join(" | ")));
        let sep: Vec<&str> = projected.columns.iter().map(|_| "---").collect();
        lines.push(format!("| {} |", sep.join(" | ")));
    }
    for row in &projected.rows {
        let cells: Vec<String> = row
            .iter()
            .map(|cell| escape_markdown_cell(&format_cell_text(cell, options.null_repr)))
            .collect();
        lines.push(format!("| {} |", cells.join(" | ")));
    }
    lines.join(le)
}

fn quote_sql_identifier(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn quote_sql_table(table: &str) -> String {
    let trimmed = table.trim();
    let effective = if trimmed.is_empty() {
        "export_table"
    } else {
        trimmed
    };
    effective
        .split('.')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(quote_sql_identifier)
        .collect::<Vec<_>>()
        .join(".")
}

/// Quotes `value` as a PostgreSQL string literal that parses to the same value whether the
/// server's `standard_conforming_strings` setting is `on` or `off`.
///
/// A value without a backslash is emitted with the standard `'...'` form and doubled single
/// quotes; that form is unambiguous in both modes, so plain values keep their existing
/// output. A value that contains a backslash is emitted with the escape-string form
/// `E'...'`, in which backslashes are always escape characters regardless of the server
/// setting: every `\` is doubled, `'` is doubled, and raw line breaks are written as the
/// `\r` and `\n` escapes so the literal always stays on a single line.
fn quote_sql_string(value: &str) -> String {
    if !value.contains('\\') {
        return format!("'{}'", value.replace('\'', "''"));
    }

    let mut out = String::with_capacity(value.len() * 2 + 3);
    out.push_str("E'");
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("''"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out.push('\'');
    out
}

fn quote_sql_literal(value: &DataValue) -> String {
    match value {
        DataValue::Null => "NULL".to_string(),
        DataValue::Bool(v) => {
            if *v {
                "TRUE".to_string()
            } else {
                "FALSE".to_string()
            }
        }
        DataValue::Int(v) => v.to_string(),
        DataValue::Float(v) => {
            if v.is_finite() {
                v.to_string()
            } else {
                format!("'{}'", v.to_string().replace('\'', "''"))
            }
        }
        DataValue::Decimal(v) => {
            let trimmed = v.trim();
            if !trimmed.is_empty()
                && trimmed
                    .chars()
                    .all(|ch| ch.is_ascii_digit() || ch == '-' || ch == '+' || ch == '.')
            {
                trimmed.to_string()
            } else {
                quote_sql_string(trimmed)
            }
        }
        DataValue::String(s)
        | DataValue::Timestamp(s)
        | DataValue::Uuid(s)
        | DataValue::ObjectId(s) => quote_sql_string(s),
        DataValue::Bytes(bytes) => {
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            format!("'\\x{hex}'")
        }
        DataValue::Json(v) => {
            let json = serde_json::to_string(v).unwrap_or_else(|_| "{}".to_string());
            quote_sql_string(&json)
        }
    }
}

fn format_sql(projected: &ProjectedTabular<'_>, options: &ExportOptions) -> String {
    let le = options.line_ending.as_str();
    if projected.rows.is_empty() {
        return "-- No rows to export".to_string();
    }
    let table = quote_sql_table(&options.sql_table_name);
    let cols = projected
        .columns
        .iter()
        .map(|c| quote_sql_identifier(&c.name))
        .collect::<Vec<_>>()
        .join(", ");
    let batch_size = options.sql_batch_size.max(1);
    let mut statements = Vec::new();
    for chunk in projected.rows.chunks(batch_size) {
        let tuples: Vec<String> = chunk
            .iter()
            .map(|row| {
                let vals = row
                    .iter()
                    .map(|cell| quote_sql_literal(cell))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("({vals})")
            })
            .collect();
        statements.push(format!(
            "INSERT INTO {table} ({cols}) VALUES{le}  {};",
            tuples.join(&format!(",{le}  "))
        ));
    }
    statements.join(le)
}

/// Formats a query result into the requested export string according to `options`.
pub fn export_result_to_string(result: &QueryResult, options: &ExportOptions) -> Result<String> {
    let tab = result
        .as_tabular()
        .ok_or_else(|| QdxError::Config("Active result has no rows to export".into()))?;
    let projected = project_tabular(&tab, options)?;
    match options.format {
        ExportFormat::Csv => format_delimited(&projected, options.delimiter.as_byte(), options),
        ExportFormat::Tsv => format_delimited(&projected, b'\t', options),
        ExportFormat::Json | ExportFormat::JsonLines => format_json(&projected, options),
        ExportFormat::Html => Ok(format_html(&projected, options)),
        ExportFormat::Markdown => Ok(format_markdown(&projected, options)),
        ExportFormat::Sql => Ok(format_sql(&projected, options)),
    }
}

/// Generates a bounded preview of the export output using up to `max_preview_rows`.
pub fn export_result_preview(
    result: &QueryResult,
    options: &ExportOptions,
    max_preview_rows: usize,
) -> Result<String> {
    let mut preview_opts = options.clone();
    let capped = preview_opts
        .max_rows
        .map_or(max_preview_rows, |limit| limit.min(max_preview_rows));
    preview_opts.max_rows = Some(capped);
    export_result_to_string(result, &preview_opts)
}

/// Formats and writes exported rows directly to `path`, returning byte and row counts.
pub fn write_export_file(
    path: &Path,
    result: &QueryResult,
    options: &ExportOptions,
) -> Result<ExportFileSummary> {
    if path.as_os_str().is_empty() {
        return Err(QdxError::Config("Destination file path is required".into()));
    }
    let tab = result
        .as_tabular()
        .ok_or_else(|| QdxError::Config("Active result has no rows to export".into()))?;
    let projected = project_tabular(&tab, options)?;
    let rows_exported = projected.rows.len();
    let columns_exported = projected.columns.len();

    let body = match options.format {
        ExportFormat::Csv => format_delimited(&projected, options.delimiter.as_byte(), options)?,
        ExportFormat::Tsv => format_delimited(&projected, b'\t', options)?,
        ExportFormat::Json | ExportFormat::JsonLines => format_json(&projected, options)?,
        ExportFormat::Html => format_html(&projected, options),
        ExportFormat::Markdown => format_markdown(&projected, options),
        ExportFormat::Sql => format_sql(&projected, options),
    };

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }

    let mut bytes = Vec::with_capacity(body.len() + 3);
    if options.include_bom && matches!(options.format, ExportFormat::Csv | ExportFormat::Tsv) {
        bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    }
    bytes.extend_from_slice(body.as_bytes());
    fs::write(path, &bytes)?;

    Ok(ExportFileSummary {
        path: path.to_path_buf(),
        bytes_written: bytes.len(),
        rows_exported,
        columns_exported,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{MutationResult, QueryResultKind};
    use tempfile::TempDir;

    fn sample_result() -> QueryResult {
        QueryResult {
            statement_index: 0,
            elapsed_ms: 12,
            warnings: Vec::new(),
            result: QueryResultKind::Tabular(TabularResult {
                columns: vec![
                    ColumnMeta {
                        name: "id".into(),
                        data_type: "int4".into(),
                        nullable: false,
                        is_primary_key: true,
                    },
                    ColumnMeta {
                        name: "name".into(),
                        data_type: "text".into(),
                        nullable: false,
                        is_primary_key: false,
                    },
                    ColumnMeta {
                        name: "note".into(),
                        data_type: "text".into(),
                        nullable: true,
                        is_primary_key: false,
                    },
                ],
                rows: vec![
                    vec![
                        DataValue::Int(1),
                        DataValue::String("O'Brien".into()),
                        DataValue::Null,
                    ],
                    vec![
                        DataValue::Int(2),
                        DataValue::String("<script>a|b</script>".into()),
                        DataValue::String("line1\nline2".into()),
                    ],
                ],
                total_rows: Some(2),
                truncated: false,
            }),
        }
    }

    #[test]
    fn csv_supports_custom_delimiter_quoting_nulls_and_column_subset() {
        let res = sample_result();
        let opts = ExportOptions {
            format: ExportFormat::Csv,
            include_headers: true,
            delimiter: CsvDelimiter::Semicolon,
            quote_style: CsvQuoteStyle::Always,
            line_ending: LineEnding::Crlf,
            null_repr: NullRepresentation::UpperNull,
            selected_columns: Some(vec![0, 2]),
            ..Default::default()
        };
        let out = export_result_to_string(&res, &opts).unwrap();
        assert!(out.starts_with("\"id\";\"note\"\r\n\"1\";\"NULL\"\r\n"));
        assert!(out.contains("\"2\";\"line1\nline2\"\r\n"));
    }

    #[test]
    fn html_escapes_content_and_supports_fragment_and_standalone() {
        let res = sample_result();
        let standalone = ExportOptions {
            format: ExportFormat::Html,
            html_standalone: true,
            html_title: "Orders & <Report>".into(),
            null_repr: NullRepresentation::Dash,
            ..Default::default()
        };
        let html = export_result_to_string(&res, &standalone).unwrap();
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("<title>Orders &amp; &lt;Report&gt;</title>"));
        assert!(html.contains("&lt;script&gt;a|b&lt;/script&gt;"));
        assert!(html.contains("<td class=\"null\">-</td>"));

        let fragment = ExportOptions {
            format: ExportFormat::Html,
            html_standalone: false,
            include_headers: false,
            ..Default::default()
        };
        let frag = export_result_to_string(&res, &fragment).unwrap();
        assert!(!frag.contains("<!DOCTYPE html>"));
        assert!(frag.starts_with("<table>"));
        assert!(!frag.contains("<thead>"));
    }

    #[test]
    fn json_jsonl_markdown_and_sql_exports_work() {
        let res = sample_result();

        let json = export_result_to_string(
            &res,
            &ExportOptions {
                format: ExportFormat::Json,
                pretty_json: false,
                max_rows: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(json, "[{\"id\":1,\"name\":\"O'Brien\",\"note\":null}]");

        let jsonl = export_result_to_string(
            &res,
            &ExportOptions {
                format: ExportFormat::JsonLines,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(jsonl.lines().count(), 2);

        let md = export_result_to_string(
            &res,
            &ExportOptions {
                format: ExportFormat::Markdown,
                null_repr: NullRepresentation::UpperNull,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(md.contains("| id | name | note |"));
        assert!(md.contains("| 1 | O'Brien | NULL |"));
        assert!(md.contains("a\\|b"));
        assert!(md.contains("line1<br>line2"));

        let sql = export_result_to_string(
            &res,
            &ExportOptions {
                format: ExportFormat::Sql,
                sql_table_name: "public.accounts".into(),
                sql_batch_size: 50,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            sql.contains("INSERT INTO \"public\".\"accounts\" (\"id\", \"name\", \"note\") VALUES")
        );
        assert!(sql.contains("(1, 'O''Brien', NULL)"));
    }

    #[test]
    fn write_export_file_writes_bom_and_reports_summary_and_rejects_mutations() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nested/accounts.csv");
        let res = sample_result();
        let opts = ExportOptions {
            format: ExportFormat::Csv,
            include_bom: true,
            ..Default::default()
        };
        let summary = write_export_file(&path, &res, &opts).unwrap();
        assert_eq!(summary.rows_exported, 2);
        assert_eq!(summary.columns_exported, 3);
        let raw = fs::read(&path).unwrap();
        assert_eq!(&raw[..3], &[0xEF, 0xBB, 0xBF]);

        let mutation = QueryResult {
            statement_index: 0,
            elapsed_ms: 3,
            warnings: Vec::new(),
            result: QueryResultKind::Mutation(MutationResult {
                affected_rows: 1,
                summary: "UPDATE 1".into(),
            }),
        };
        assert!(export_result_to_string(&mutation, &ExportOptions::default()).is_err());
    }

    /// Builds a single-row result whose columns are named `c0..cN`.
    fn cells_result(cells: Vec<DataValue>) -> QueryResult {
        let columns = (0..cells.len())
            .map(|i| ColumnMeta {
                name: format!("c{i}"),
                data_type: "text".into(),
                nullable: true,
                is_primary_key: false,
            })
            .collect();
        QueryResult {
            statement_index: 0,
            elapsed_ms: 1,
            warnings: Vec::new(),
            result: QueryResultKind::Tabular(TabularResult {
                columns,
                rows: vec![cells],
                total_rows: Some(1),
                truncated: false,
            }),
        }
    }

    #[test]
    fn neutralize_spreadsheet_cell_prefixes_formula_triggers_and_flattens_bare_cr() {
        assert_eq!(neutralize_spreadsheet_cell("=1+1"), "'=1+1");
        assert_eq!(neutralize_spreadsheet_cell(" =cmd"), "' =cmd");
        assert_eq!(neutralize_spreadsheet_cell("+1"), "'+1");
        assert_eq!(neutralize_spreadsheet_cell("-1"), "'-1");
        assert_eq!(neutralize_spreadsheet_cell("@sum(A1)"), "'@sum(A1)");
        assert_eq!(neutralize_spreadsheet_cell("\t=1+1"), "'\t=1+1");
        assert_eq!(neutralize_spreadsheet_cell("\r=1+1"), "' =1+1");

        // A bare CR is replaced by a space; a CRLF pair is kept as is.
        assert_eq!(neutralize_spreadsheet_cell("a\rb"), "a b");
        assert_eq!(neutralize_spreadsheet_cell("a\r\nb"), "a\r\nb");

        // Harmless values are returned borrowed and untouched.
        assert!(matches!(
            neutralize_spreadsheet_cell("Tom & Jerry"),
            Cow::Borrowed("Tom & Jerry")
        ));
        assert!(matches!(
            neutralize_spreadsheet_cell("a - b"),
            Cow::Borrowed("a - b")
        ));
        assert!(matches!(neutralize_spreadsheet_cell(""), Cow::Borrowed("")));
    }

    #[test]
    fn csv_and_tsv_exports_neutralize_text_cells_but_keep_numbers_numeric() {
        let csv = export_result_to_string(
            &cells_result(vec![
                DataValue::String("=1+1".into()),
                DataValue::String(" =cmd".into()),
                DataValue::String("+1".into()),
                DataValue::String("@sum(A1)".into()),
                DataValue::String("a\rb".into()),
                DataValue::Int(-42),
                DataValue::Float(-1.5),
                DataValue::Decimal("-3.25".into()),
            ]),
            &ExportOptions::default(),
        )
        .unwrap();
        assert_eq!(
            csv,
            "c0,c1,c2,c3,c4,c5,c6,c7\n\
             '=1+1,' =cmd,'+1,'@sum(A1),a b,-42,-1.5,-3.25\n"
        );

        // A leading tab is quoted by the TSV writer, and the `-` NULL marker stays numeric.
        let tsv = export_result_to_string(
            &cells_result(vec![DataValue::String("\t=1+1".into()), DataValue::Null]),
            &ExportOptions {
                format: ExportFormat::Tsv,
                null_repr: NullRepresentation::Dash,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(tsv, "c0\tc1\n\"'\t=1+1\"\t-\n");

        // Column names are spreadsheet cells too.
        let header = QueryResult {
            statement_index: 0,
            elapsed_ms: 1,
            warnings: Vec::new(),
            result: QueryResultKind::Tabular(TabularResult {
                columns: vec![ColumnMeta {
                    name: "=HYPERLINK(\"http://evil.example\")".into(),
                    data_type: "text".into(),
                    nullable: true,
                    is_primary_key: false,
                }],
                rows: vec![vec![DataValue::Int(1)]],
                total_rows: Some(1),
                truncated: false,
            }),
        };
        let csv = export_result_to_string(&header, &ExportOptions::default()).unwrap();
        assert_eq!(csv, "\"'=HYPERLINK(\"\"http://evil.example\"\")\"\n1\n");
    }

    #[test]
    fn is_plain_decimal_accepts_only_strict_decimal_numbers() {
        for plain in ["0", "42", "-42", "-42.5", "0.5", "12345678901234567890.0001"] {
            assert!(is_plain_decimal(plain), "{plain}");
        }
        for other in [
            "", "-", "-0.", ".5", "+1", "1e5", "1.2.3", "--1", "1 ", " 1", "0x1F", "１２",
        ] {
            assert!(!is_plain_decimal(other), "{other}");
        }
    }

    #[test]
    fn csv_and_tsv_exports_neutralize_decimal_cells_unless_plain_numbers() {
        let opts = ExportOptions::default();
        let null_repr = opts.null_repr;

        // Formula-like driver-supplied decimals are prefixed; plain negative numbers stay numeric.
        assert_eq!(
            format_delimited_cell(&DataValue::Decimal("=1+1".into()), null_repr),
            "'=1+1"
        );
        assert_eq!(
            format_delimited_cell(&DataValue::Decimal("-42.5".into()), null_repr),
            "-42.5"
        );
        assert_eq!(
            format_delimited_cell(&DataValue::Decimal(" +1".into()), null_repr),
            "' +1"
        );
        assert_eq!(
            format_delimited_cell(&DataValue::Decimal("@sum(A1)".into()), null_repr),
            "'@sum(A1)"
        );
        // Bare carriage returns are flattened like any other cell; `\r\n` pairs are kept.
        assert_eq!(
            format_delimited_cell(&DataValue::Decimal("1\r2".into()), null_repr),
            "1 2"
        );
        assert_eq!(
            format_delimited_cell(&DataValue::Decimal("1\r\n2".into()), null_repr),
            "1\r\n2"
        );

        let csv = export_result_to_string(
            &cells_result(vec![
                DataValue::Decimal("=1+1".into()),
                DataValue::Decimal("-42.5".into()),
            ]),
            &opts,
        )
        .unwrap();
        assert_eq!(csv, "c0,c1\n'=1+1,-42.5\n");
    }

    #[test]
    fn markdown_export_escapes_html_entities_and_bare_carriage_returns() {
        assert_eq!(
            escape_markdown_cell("<b>&|x</b>\ry"),
            "&lt;b&gt;&amp;\\|x&lt;/b&gt;<br>y"
        );

        let md = export_result_to_string(
            &cells_result(vec![
                DataValue::String("<script>alert(1)</script>".into()),
                DataValue::String("Tom & Jerry".into()),
                DataValue::String("a\rb".into()),
                DataValue::String("c\r\nd".into()),
            ]),
            &ExportOptions {
                format: ExportFormat::Markdown,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            md,
            "| c0 | c1 | c2 | c3 |\n\
             | --- | --- | --- | --- |\n\
             | &lt;script&gt;alert\\(1\\)&lt;/script&gt; | Tom &amp; Jerry | a<br>b | c<br>d |"
        );
    }

    #[test]
    fn markdown_export_neutralises_links_and_images() {
        // An image makes every viewer's renderer fetch the attacker's URL; a link shows
        // attacker-chosen text over it. Neither markup can survive the cell escaping.
        assert_eq!(
            escape_markdown_cell("![x](https://evil.example/t.png)"),
            r"\!\[x\]\(https://evil.example/t.png\)"
        );
        assert_eq!(
            escape_markdown_cell("[docs](javascript:alert(1))"),
            r"\[docs\]\(javascript:alert\(1\)\)"
        );
        // Backslashes already present in the text are escaped first, so they cannot undo
        // the escaping that follows them.
        assert_eq!(escape_markdown_cell(r"\[x](y)"), r"\\\[x\]\(y\)");

        let md = export_result_to_string(
            &cells_result(vec![
                DataValue::String("![x](https://evil.example/t.png)".into()),
                DataValue::String("See [docs](https://evil.example)".into()),
                DataValue::String("Tom & Jerry (2000) [HD]!".into()),
            ]),
            &ExportOptions {
                format: ExportFormat::Markdown,
                ..Default::default()
            },
        )
        .unwrap();
        let expected = [
            "| c0 | c1 | c2 |",
            "| --- | --- | --- |",
            r"| \!\[x\]\(https://evil.example/t.png\) | See \[docs\]\(https://evil.example\) | Tom &amp; Jerry \(2000\) \[HD\]\! |",
        ]
        .join("\n");
        assert_eq!(md, expected);
    }

    #[test]
    fn sql_string_literals_with_backslashes_use_postgres_escape_string_syntax() {
        // A trailing backslash would otherwise escape the closing quote when the server has
        // `standard_conforming_strings` off, so the literal could never terminate cleanly.
        let trailing = quote_sql_literal(&DataValue::String("C:\\Users\\alice\\".into()));
        assert_eq!(trailing, r"E'C:\\Users\\alice\\'");

        let only_backslash = quote_sql_literal(&DataValue::String("\\".into()));
        assert_eq!(only_backslash, r"E'\\'");

        // A backslash-escaped quote would otherwise swallow the closing quote and let the
        // rest of the statement be read as part of the string.
        let escaped_quote = quote_sql_literal(&DataValue::String(r"\'".into()));
        assert_eq!(escaped_quote, r"E'\\'''");

        // Inside `E'...'` every backslash is doubled, quotes are doubled, and raw line
        // breaks become `\r` / `\n` so the literal always stays on one line.
        let mixed = quote_sql_literal(&DataValue::String("a\\b'c\r\nd".into()));
        assert_eq!(mixed, r"E'a\\b''c\r\nd'");

        // The same quoting covers every text-like variant and other data-derived text.
        let uuid = quote_sql_literal(&DataValue::Uuid(r"\'".into()));
        assert_eq!(uuid, r"E'\\'''");
        let decimal = quote_sql_literal(&DataValue::Decimal(r"1\2".into()));
        assert_eq!(decimal, r"E'1\\2'");
        let json_text = quote_sql_string(r#"{"path":"C:\\tmp"}"#);
        assert_eq!(json_text, r#"E'{"path":"C:\\\\tmp"}'"#);
    }

    #[test]
    fn sql_string_literals_without_backslashes_keep_standard_quoting() {
        let quoted = quote_sql_literal(&DataValue::String("O'Brien".into()));
        assert_eq!(quoted, "'O''Brien'");

        // Raw line breaks in plain strings are left exactly as they are.
        let multiline = quote_sql_literal(&DataValue::String("line1\nline2".into()));
        assert_eq!(multiline, "'line1\nline2'");

        let empty = quote_sql_literal(&DataValue::String(String::new()));
        assert_eq!(empty, "''");

        let sql = export_result_to_string(
            &cells_result(vec![
                DataValue::String("C:\\dir\\".into()),
                DataValue::String(r"\'".into()),
                DataValue::String("O'Brien".into()),
            ]),
            &ExportOptions {
                format: ExportFormat::Sql,
                ..Default::default()
            },
        )
        .unwrap();
        let expected = concat!(
            "INSERT INTO \"export_table\" (\"c0\", \"c1\", \"c2\") VALUES",
            "\n  ",
            r"(E'C:\\dir\\', E'\\''', 'O''Brien');"
        );
        assert_eq!(sql, expected);
    }
}
