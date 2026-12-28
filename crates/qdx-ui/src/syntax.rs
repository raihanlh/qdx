//! Fast, zero-dependency syntax highlighting, Postman-style `{{variable}}`
//! coloring, response format detection, and bounded pretty-formatting helpers.

use std::ops::Range;
use std::rc::Rc;

use gpui_kit::component::input::{
    EditorState, FoldRange, HighlightStyleResolver, InputEdit, InputHighlighter,
    InputHighlighterFactory, Rope, RopeExt as _, TextDecoration,
};
use gpui_kit::{Context, FontWeight, HighlightStyle, Hsla, SharedString, Window};
use qdx_api::model::VariableScope;
use qdx_api::vars::VariableContext;

/// Maximum document size tokenized eagerly and cached in full.
const FULL_CACHE_MAX_BYTES: usize = 128 * 1024;
/// Maximum viewport slice size tokenized on demand for large documents.
const MAX_VIEWPORT_LEX_BYTES: usize = 32 * 1024;
/// Maximum document size scanned for fold ranges.
const MAX_FOLD_DOC_BYTES: usize = 256 * 1024;
/// Maximum number of fold ranges emitted for one document.
const MAX_FOLD_RANGES: usize = 2_000;
/// Maximum snippet length highlighted via `StyledText`.
const MAX_STYLED_TEXT_BYTES: usize = 64 * 1024;
/// Maximum input size scanned for `{{var}}` template decorations.
const MAX_VAR_SCAN_BYTES: usize = 128 * 1024;
/// Maximum number of `{{var}}` spans returned per field.
const MAX_VAR_SPANS: usize = 512;
/// Maximum JSON body size pretty-printed via `serde_json`.
pub const MAX_PRETTY_JSON_BYTES: usize = 2 * 1024 * 1024;
/// Maximum HTML/XML body size pretty-printed by the markup indenter.
pub const MAX_PRETTY_MARKUP_BYTES: usize = 512 * 1024;
/// Maximum HTML body size passed into the native `TextView` preview.
pub const MAX_HTML_PREVIEW_BYTES: usize = 512 * 1024;
/// Maximum nesting depth emitted by the markup indenter.
const MAX_MARKUP_INDENT: usize = 32;

/// Languages supported by the built-in O(N) lexers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyntaxLang {
    Json,
    Html,
    Xml,
    JavaScript,
    Graphql,
    Sql,
    Shell,
    Rust,
    Go,
    Python,
}

impl SyntaxLang {
    pub fn parse(lang: &str) -> Option<Self> {
        match lang.trim().to_ascii_lowercase().as_str() {
            "json" | "jsonc" => Some(Self::Json),
            "html" | "htm" | "xhtml" => Some(Self::Html),
            "xml" | "svg" => Some(Self::Xml),
            "javascript" | "js" | "jsx" | "ts" | "typescript" => Some(Self::JavaScript),
            "graphql" | "gql" => Some(Self::Graphql),
            "sql" | "postgres" | "postgresql" | "mysql" | "sqlite" | "duckdb" | "clickhouse" => {
                Some(Self::Sql)
            }
            "shell" | "sh" | "bash" | "curl" | "httpie" => Some(Self::Shell),
            "rust" | "rs" => Some(Self::Rust),
            "go" | "golang" => Some(Self::Go),
            "python" | "py" => Some(Self::Python),
            _ => None,
        }
    }
}

/// Display mode for the API response body pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResponseBodyMode {
    #[default]
    Pretty,
    Raw,
    Preview,
}

/// Format selector / detector result for API response bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResponseFormat {
    #[default]
    Auto,
    Json,
    Html,
    Xml,
    JavaScript,
    Text,
}

/// Installs the built-in `qdx` highlighter factory onto an `EditorState`.
pub fn qdx_highlighter_factory() -> InputHighlighterFactory {
    Rc::new(|lang: &str| {
        SyntaxLang::parse(lang)
            .map(|parsed| Box::new(QdxInputHighlighter::new(parsed, lang)) as Box<dyn InputHighlighter>)
    })
}

/// Produces sorted, non-overlapping highlight runs for `StyledText`.
/// Returns an empty vector when `text` is empty, oversized, or unstyled.
pub fn syntax_highlights(
    text: &str,
    lang: &str,
    resolver: &dyn HighlightStyleResolver,
) -> Vec<(Range<usize>, HighlightStyle)> {
    if text.is_empty() || text.len() > MAX_STYLED_TEXT_BYTES {
        return Vec::new();
    }
    let Some(parsed) = SyntaxLang::parse(lang) else {
        return Vec::new();
    };
    let tokens = tokenize(text, parsed);
    let mut out = Vec::new();
    let mut cursor = 0usize;
    for (range, scope) in tokens {
        let start = range.start.max(cursor).min(text.len());
        let end = range.end.min(text.len());
        if start >= end || !text.is_char_boundary(start) || !text.is_char_boundary(end) {
            continue;
        }
        if let Some(style) = resolver.style(scope) {
            out.push((start..end, style));
            cursor = end;
        }
    }
    out
}

/// Scans `{{variable}}` spans in `text` and reports whether each resolves in `vars`.
///
/// Unclosed `{{` tokens stop at the end of the line so they never swallow later lines.
pub fn scan_template_var_spans(text: &str, vars: &VariableContext) -> Vec<(Range<usize>, bool)> {
    if !text.contains("{{") {
        return Vec::new();
    }
    let limit = floor_char_boundary_str(text, MAX_VAR_SCAN_BYTES.min(text.len()));
    let slice = &text[..limit];
    let bytes = slice.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i + 1 < bytes.len() && out.len() < MAX_VAR_SPANS {
        if bytes[i] == b'{' && bytes[i + 1] == b'{' {
            let open = i;
            let mut j = i + 2;
            let mut close = None;
            while j + 1 < bytes.len() {
                if bytes[j] == b'\n' || bytes[j] == b'\r' {
                    break;
                }
                if bytes[j] == b'}' && bytes[j + 1] == b'}' {
                    close = Some(j + 2);
                    break;
                }
                j += 1;
            }
            if let Some(close_end) = close {
                let raw = &slice[open + 2..close_end - 2];
                let trimmed = raw.trim();
                if !trimmed.is_empty()
                    && slice.is_char_boundary(open)
                    && slice.is_char_boundary(close_end)
                {
                    let resolved = if !raw.contains("{{") && vars.lookup(trimmed).is_some() {
                        true
                    } else {
                        let spans = vars.inspect_template(&slice[open..close_end]);
                        spans
                            .first()
                            .is_some_and(|s| s.scope != VariableScope::Unresolved)
                    };
                    out.push((open..close_end, resolved));
                }
                i = close_end;
                continue;
            }
            i += 2;
            continue;
        }
        i += 1;
    }

    out
}

/// Postman-style highlight for a `{{variable}}` span:
/// resolved -> `resolved_color` (info/blue), unresolved -> `unresolved_color` (danger/red).
pub fn template_var_style(
    resolved: bool,
    resolved_color: Hsla,
    unresolved_color: Hsla,
) -> HighlightStyle {
    let base = if resolved {
        resolved_color
    } else {
        unresolved_color
    };
    HighlightStyle {
        color: Some(base),
        background_color: Some(base.opacity(0.16)),
        font_weight: Some(FontWeight::MEDIUM),
        ..Default::default()
    }
}

/// Returns `StyledText`-compatible `{{variable}}` highlights.
pub fn template_var_highlights(
    text: &str,
    vars: &VariableContext,
    resolved_color: Hsla,
    unresolved_color: Hsla,
) -> Vec<(Range<usize>, HighlightStyle)> {
    scan_template_var_spans(text, vars)
        .into_iter()
        .map(|(range, resolved)| {
            (
                range,
                template_var_style(resolved, resolved_color, unresolved_color),
            )
        })
        .collect()
}

/// Returns `TextDecoration`s for `TextareaState::set_decorations` or `TextDecorationCollection::set`.
pub fn template_var_decorations(
    text: &str,
    vars: &VariableContext,
    resolved_color: Hsla,
    unresolved_color: Hsla,
) -> Vec<TextDecoration> {
    scan_template_var_spans(text, vars)
        .into_iter()
        .map(|(range, resolved)| {
            TextDecoration::new(
                range,
                template_var_style(resolved, resolved_color, unresolved_color),
            )
        })
        .collect()
}

/// Detects the effective response format from `Content-Type` header and body prefix.
pub fn detect_response_format(content_type: Option<&str>, body: &str) -> ResponseFormat {
    if let Some(ct) = content_type {
        let media = ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if media.contains("json") {
            return ResponseFormat::Json;
        }
        if media.contains("html") || media.contains("xhtml") {
            return ResponseFormat::Html;
        }
        if media.contains("xml") || media.contains("svg") {
            return ResponseFormat::Xml;
        }
        if media.contains("javascript") || media.contains("ecmascript") {
            return ResponseFormat::JavaScript;
        }
    }

    let trimmed = body.trim_start();
    if trimmed.is_empty() {
        return ResponseFormat::Text;
    }
    let head_end = floor_char_boundary_str(trimmed, 64.min(trimmed.len()));
    let head_lower = trimmed[..head_end].to_ascii_lowercase();

    if head_lower.starts_with("<!doctype html")
        || head_lower.starts_with("<html")
        || head_lower.starts_with("<head")
        || head_lower.starts_with("<body")
    {
        return ResponseFormat::Html;
    }
    if head_lower.starts_with("<?xml") {
        return ResponseFormat::Xml;
    }
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && body.len() <= MAX_PRETTY_JSON_BYTES
        && serde_json::from_str::<serde_json::Value>(trimmed).is_ok()
    {
        return ResponseFormat::Json;
    }

    ResponseFormat::Text
}

/// Maps a `ResponseFormat` to the highlighter language name.
pub fn response_format_language(fmt: ResponseFormat) -> &'static str {
    match fmt {
        ResponseFormat::Json => "json",
        ResponseFormat::Html => "html",
        ResponseFormat::Xml => "xml",
        ResponseFormat::JavaScript => "javascript",
        ResponseFormat::Text | ResponseFormat::Auto => "text",
    }
}

/// Pretty-formats a response or request body with strict size bounds.
pub fn pretty_format_body(body: &str, fmt: ResponseFormat) -> String {
    match fmt {
        ResponseFormat::Json if body.len() <= MAX_PRETTY_JSON_BYTES => {
            serde_json::from_str::<serde_json::Value>(body)
                .ok()
                .and_then(|v| serde_json::to_string_pretty(&v).ok())
                .unwrap_or_else(|| body.to_string())
        }
        ResponseFormat::Html | ResponseFormat::Xml if body.len() <= MAX_PRETTY_MARKUP_BYTES => {
            pretty_format_markup(body)
        }
        _ => body.to_string(),
    }
}

/// Returns bounded HTML safe for passing to `TextViewState::html`.
pub fn html_preview_body(body: &str) -> (String, bool) {
    if body.len() <= MAX_HTML_PREVIEW_BYTES {
        return (body.to_string(), false);
    }
    let end = floor_char_boundary_str(body, MAX_HTML_PREVIEW_BYTES);
    (body[..end].to_string(), true)
}

/// Returns readable plain text for the `Preview` tab on non-HTML responses.
/// Top-level JSON string literals are unescaped for easier reading.
pub fn text_preview_body(body: &str, fmt: ResponseFormat) -> String {
    if fmt == ResponseFormat::Json
        && body.len() <= MAX_PRETTY_JSON_BYTES
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(body)
    {
        if let serde_json::Value::String(s) = value {
            return s;
        }
        if let Ok(pretty) = serde_json::to_string_pretty(&value) {
            return pretty;
        }
    }
    body.to_string()
}

/// Built-in parser-independent `InputHighlighter` with full caching for files
/// up to 128 KiB and viewport-scoped lexing above that threshold.
struct QdxInputHighlighter {
    lang: SyntaxLang,
    lang_name: SharedString,
    rope: Rope,
    cached_spans: Vec<(Range<usize>, &'static str)>,
    cached_full: bool,
}

impl QdxInputHighlighter {
    fn new(lang: SyntaxLang, lang_name: &str) -> Self {
        Self {
            lang,
            lang_name: SharedString::from(lang_name.to_string()),
            rope: Rope::new(),
            cached_spans: Vec::new(),
            cached_full: true,
        }
    }
}

impl InputHighlighter for QdxInputHighlighter {
    fn language(&self) -> SharedString {
        self.lang_name.clone()
    }

    fn update(
        &mut self,
        _edit: Option<InputEdit>,
        text: &Rope,
        _folding: bool,
        _window: &mut Window,
        _cx: &mut Context<EditorState>,
    ) {
        self.rope = text.clone();
        if text.len() <= FULL_CACHE_MAX_BYTES {
            let owned = text.to_string();
            self.cached_spans = tokenize(&owned, self.lang);
            self.cached_full = true;
        } else {
            self.cached_spans.clear();
            self.cached_full = false;
        }
    }

    fn styles(
        &self,
        range: &Range<usize>,
        resolver: &dyn HighlightStyleResolver,
    ) -> Vec<(Range<usize>, HighlightStyle)> {
        let len = self.rope.len();
        let start = floor_char_boundary_rope(&self.rope, range.start.min(len));
        let end = floor_char_boundary_rope(&self.rope, range.end.min(len));
        if start >= end {
            return Vec::new();
        }

        if self.cached_full {
            let first = self.cached_spans.partition_point(|(r, _)| r.end <= start);
            let iter = self.cached_spans[first..]
                .iter()
                .take_while(|(r, _)| r.start < end)
                .map(|(r, name)| (r.clone(), *name));
            return build_style_runs(start..end, iter, resolver);
        }

        if end - start > MAX_VIEWPORT_LEX_BYTES {
            return vec![(start..end, HighlightStyle::default())];
        }

        let start_row = self.rope.offset_to_point(start).row;
        let end_row = self.rope.offset_to_point(end.saturating_sub(1)).row;
        let line_start = self.rope.line_start_offset(start_row);
        let line_end = self.rope.line_end_offset(end_row).min(len);
        let (slice_start, slice_end) = if line_end.saturating_sub(line_start) <= MAX_VIEWPORT_LEX_BYTES {
            (
                floor_char_boundary_rope(&self.rope, line_start),
                floor_char_boundary_rope(&self.rope, line_end),
            )
        } else {
            (start, end)
        };
        if slice_start >= slice_end {
            return vec![(start..end, HighlightStyle::default())];
        }

        let slice_str = self.rope.slice(slice_start..slice_end).to_string();
        let tokens = tokenize(&slice_str, self.lang);
        let iter = tokens
            .into_iter()
            .map(|(r, name)| ((r.start + slice_start)..(r.end + slice_start), name));
        build_style_runs(start..end, iter, resolver)
    }

    fn fold_ranges(&self, text: &Rope) -> Vec<FoldRange> {
        if !matches!(
            self.lang,
            SyntaxLang::Json
                | SyntaxLang::JavaScript
                | SyntaxLang::Graphql
                | SyntaxLang::Rust
                | SyntaxLang::Go
        ) || text.len() > MAX_FOLD_DOC_BYTES
        {
            return Vec::new();
        }
        compute_brace_folds(&text.to_string())
    }
}

fn build_style_runs(
    range: Range<usize>,
    tokens: impl Iterator<Item = (Range<usize>, &'static str)>,
    resolver: &dyn HighlightStyleResolver,
) -> Vec<(Range<usize>, HighlightStyle)> {
    let mut out: Vec<(Range<usize>, HighlightStyle)> = Vec::new();
    let mut cursor = range.start;

    for (tok_range, name) in tokens {
        let s = tok_range.start.max(cursor).min(range.end);
        let e = tok_range.end.min(range.end);
        if s >= e {
            continue;
        }
        let style = resolver.style(name).unwrap_or_default();
        if s > cursor {
            push_run(&mut out, cursor..s, HighlightStyle::default());
        }
        push_run(&mut out, s..e, style);
        cursor = e;
    }

    if cursor < range.end {
        push_run(&mut out, cursor..range.end, HighlightStyle::default());
    }
    if out.is_empty() && range.start < range.end {
        out.push((range, HighlightStyle::default()));
    }
    out
}

fn push_run(out: &mut Vec<(Range<usize>, HighlightStyle)>, range: Range<usize>, style: HighlightStyle) {
    if range.start >= range.end {
        return;
    }
    if let Some((prev_range, prev_style)) = out.last_mut()
        && prev_range.end == range.start
        && *prev_style == style
    {
        prev_range.end = range.end;
        return;
    }
    out.push((range, style));
}

fn floor_char_boundary_str(s: &str, mut index: usize) -> usize {
    index = index.min(s.len());
    while index > 0 && !s.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn floor_char_boundary_rope(rope: &Rope, mut index: usize) -> usize {
    index = index.min(rope.len());
    while index > 0 && !rope.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn compute_brace_folds(src: &str) -> Vec<FoldRange> {
    let bytes = src.as_bytes();
    let mut folds = Vec::new();
    let mut stack: Vec<(u8, usize)> = Vec::new();
    let mut line = 0usize;
    let mut i = 0usize;

    while i < bytes.len() && folds.len() < MAX_FOLD_RANGES {
        let b = bytes[i];
        match b {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b'"' | b'\'' => {
                let quote = b;
                i += 1;
                while i < bytes.len() {
                    let c = bytes[i];
                    if c == b'\\' {
                        i += 2;
                        continue;
                    }
                    if c == b'\n' {
                        line += 1;
                    }
                    i += 1;
                    if c == quote {
                        break;
                    }
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < bytes.len() {
                    if bytes[i] == b'\n' {
                        line += 1;
                    }
                    if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            }
            b'{' | b'[' => {
                stack.push((b, line));
                i += 1;
            }
            b'}' | b']' => {
                let opener = if b == b'}' { b'{' } else { b'[' };
                if let Some((top, start_line)) = stack.last().copied()
                    && top == opener
                {
                    stack.pop();
                    if line > start_line {
                        folds.push(FoldRange::new(start_line, line));
                    }
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    folds.sort_by_key(|f| (f.start_line, f.end_line));
    folds
}

// ============================================================================
// Pure-Rust O(N) Lexers
// ============================================================================

fn tokenize(src: &str, lang: SyntaxLang) -> Vec<(Range<usize>, &'static str)> {
    match lang {
        SyntaxLang::Json => lex_json(src),
        SyntaxLang::Html | SyntaxLang::Xml => lex_markup(src),
        SyntaxLang::JavaScript => lex_javascript(src),
        SyntaxLang::Graphql => lex_graphql(src),
        SyntaxLang::Sql => lex_sql(src),
        SyntaxLang::Shell => lex_shell(src),
        SyntaxLang::Rust => lex_c_like(src, LangFlavor::Rust),
        SyntaxLang::Go => lex_c_like(src, LangFlavor::Go),
        SyntaxLang::Python => lex_python(src),
    }
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn skip_ws_bytes(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn scan_number(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    if i < bytes.len() && bytes[i] == b'-' {
        i += 1;
    }
    if i + 1 < bytes.len() && bytes[i] == b'0' && matches!(bytes[i + 1], b'x' | b'X' | b'b' | b'B' | b'o' | b'O') {
        i += 2;
        while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
            i += 1;
        }
        return i;
    }
    while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
        i += 1;
    }
    if i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
        i += 1;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
            i += 1;
        }
    }
    if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
        let mut e = i + 1;
        if e < bytes.len() && (bytes[e] == b'+' || bytes[e] == b'-') {
            e += 1;
        }
        if e < bytes.len() && bytes[e].is_ascii_digit() {
            while e < bytes.len() && bytes[e].is_ascii_digit() {
                e += 1;
            }
            i = e;
        }
    }
    i
}

fn advance_utf8(src: &str, i: usize) -> usize {
    src[i..]
        .chars()
        .next()
        .map_or(src.len(), |ch| i + ch.len_utf8())
}

fn emit_quoted_with_escapes(
    src: &str,
    start: usize,
    quote: u8,
    multiline: bool,
    out: &mut Vec<(Range<usize>, &'static str)>,
) -> usize {
    let bytes = src.as_bytes();
    let mut i = start + 1;
    let mut seg_start = start;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            if i > seg_start {
                out.push((seg_start..i, "string"));
            }
            let esc_end = if bytes[i + 1] == b'u' && i + 6 <= bytes.len() {
                let mut ok = true;
                for &hb in &bytes[i + 2..i + 6] {
                    if !hb.is_ascii_hexdigit() {
                        ok = false;
                        break;
                    }
                }
                if ok { i + 6 } else { i + 2 }
            } else {
                advance_utf8(src, i + 1)
            };
            out.push((i..esc_end, "string.escape"));
            i = esc_end;
            seg_start = i;
            continue;
        }
        if b == quote {
            i += 1;
            out.push((seg_start..i, "string"));
            return i;
        }
        if !multiline && b == b'\n' {
            if i > seg_start {
                out.push((seg_start..i, "string"));
            }
            return i;
        }
        i = if b.is_ascii() { i + 1 } else { advance_utf8(src, i) };
    }

    if i > seg_start {
        out.push((seg_start..i, "string"));
    }
    i
}

fn lex_json(src: &str) -> Vec<(Range<usize>, &'static str)> {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(src.len() / 8 + 4);
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push((start..i, "comment"));
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i = if bytes[i].is_ascii() { i + 1 } else { advance_utf8(src, i) };
            }
            i = (i + 2).min(bytes.len());
            out.push((start..i, "comment"));
            continue;
        }
        if b == b'"' {
            // Find closing quote to check if this string is an object property key.
            let mut end = i + 1;
            while end < bytes.len() {
                if bytes[end] == b'\\' && end + 1 < bytes.len() {
                    end = advance_utf8(src, end + 1);
                    continue;
                }
                if bytes[end] == b'"' {
                    end += 1;
                    break;
                }
                if bytes[end] == b'\n' {
                    break;
                }
                end = if bytes[end].is_ascii() {
                    end + 1
                } else {
                    advance_utf8(src, end)
                };
            }
            let after_ws = skip_ws_bytes(bytes, end);
            let is_key = after_ws < bytes.len() && bytes[after_ws] == b':';
            if is_key {
                out.push((i..end, "property"));
                i = end;
            } else {
                i = emit_quoted_with_escapes(src, i, b'"', false, &mut out);
            }
            continue;
        }
        if b.is_ascii_digit() || (b == b'-' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit()) {
            let end = scan_number(bytes, i);
            out.push((i..end, "number"));
            i = end;
            continue;
        }
        if b.is_ascii_alphabetic() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            match &src[start..i] {
                "true" | "false" => out.push((start..i, "boolean")),
                "null" => out.push((start..i, "constant")),
                _ => {}
            }
            continue;
        }
        match b {
            b'{' | b'}' | b'[' | b']' => {
                out.push((i..i + 1, "punctuation.bracket"));
                i += 1;
            }
            b':' | b',' => {
                out.push((i..i + 1, "punctuation.delimiter"));
                i += 1;
            }
            _ => {
                i = if b.is_ascii() { i + 1 } else { advance_utf8(src, i) };
            }
        }
    }

    out
}

fn lex_markup(src: &str) -> Vec<(Range<usize>, &'static str)> {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(src.len() / 8 + 4);
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'<' {
            // Comment <!-- ... -->
            if src[i..].starts_with("<!--") {
                let start = i;
                let end = src[i + 4..]
                    .find("-->")
                    .map_or(src.len(), |off| i + 4 + off + 3);
                out.push((start..end, "comment"));
                i = end;
                continue;
            }
            // CDATA <![CDATA[ ... ]]>
            if src[i..].starts_with("<![CDATA[") {
                let start = i;
                let end = src[i + 9..]
                    .find("]]>")
                    .map_or(src.len(), |off| i + 9 + off + 3);
                out.push((start..end, "string.special"));
                i = end;
                continue;
            }
            // Processing instruction <? ... ?>
            if i + 1 < bytes.len() && bytes[i + 1] == b'?' {
                let start = i;
                let end = src[i + 2..]
                    .find("?>")
                    .map_or(src.len(), |off| i + 2 + off + 2);
                out.push((start..end, "preproc"));
                i = end;
                continue;
            }
            // DOCTYPE / declaration <!...>
            if i + 1 < bytes.len() && bytes[i + 1] == b'!' {
                let start = i;
                let end = src[i + 2..]
                    .find('>')
                    .map_or(src.len(), |off| i + 2 + off + 1);
                out.push((start..end, "tag.doctype"));
                i = end;
                continue;
            }
            // Opening or closing tag.
            let is_closing = i + 1 < bytes.len() && bytes[i + 1] == b'/';
            let open_end = if is_closing { i + 2 } else { i + 1 };
            out.push((i..open_end, "punctuation.bracket"));
            i = open_end;

            // Tag name.
            let name_start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_' | b':'))
            {
                i += 1;
            }
            if i > name_start {
                out.push((name_start..i, "tag"));
            }

            // Attributes until `>` or `/>`.
            while i < bytes.len() {
                if bytes[i].is_ascii_whitespace() {
                    i += 1;
                    continue;
                }
                if bytes[i] == b'>' {
                    out.push((i..i + 1, "punctuation.bracket"));
                    i += 1;
                    break;
                }
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                    out.push((i..i + 2, "punctuation.bracket"));
                    i += 2;
                    break;
                }
                if bytes[i] == b'=' {
                    out.push((i..i + 1, "operator"));
                    i += 1;
                    continue;
                }
                if bytes[i] == b'"' || bytes[i] == b'\'' {
                    let quote = bytes[i];
                    let start = i;
                    i += 1;
                    while i < bytes.len() && bytes[i] != quote {
                        i = if bytes[i].is_ascii() {
                            i + 1
                        } else {
                            advance_utf8(src, i)
                        };
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                    out.push((start..i, "string"));
                    continue;
                }
                let attr_start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_' | b':' | b'.'))
                {
                    i += 1;
                }
                if i > attr_start {
                    out.push((attr_start..i, "attribute"));
                } else {
                    i = advance_utf8(src, i);
                }
            }
            continue;
        }
        if b == b'&' {
            let start = i;
            let mut j = i + 1;
            while j < bytes.len() && j - start <= 16 {
                let c = bytes[j];
                if c == b';' {
                    if j > start + 1 {
                        out.push((start..j + 1, "constant"));
                        i = j + 1;
                    } else {
                        i += 1;
                    }
                    break;
                }
                if !(c.is_ascii_alphanumeric() || c == b'#') {
                    i += 1;
                    break;
                }
                j += 1;
            }
            if i == start {
                i += 1;
            }
            continue;
        }
        i = if b.is_ascii() { i + 1 } else { advance_utf8(src, i) };
    }

    out
}

fn lex_javascript(src: &str) -> Vec<(Range<usize>, &'static str)> {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(src.len() / 8 + 4);
    let mut i = 0usize;
    let mut prev_dot = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push((start..i, "comment"));
            prev_dot = false;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i = if bytes[i].is_ascii() { i + 1 } else { advance_utf8(src, i) };
            }
            i = (i + 2).min(bytes.len());
            out.push((start..i, "comment"));
            prev_dot = false;
            continue;
        }
        if b == b'"' || b == b'\'' || b == b'`' {
            i = emit_quoted_with_escapes(src, i, b, b == b'`', &mut out);
            prev_dot = false;
            continue;
        }
        if b.is_ascii_digit() {
            let end = scan_number(bytes, i);
            out.push((i..end, "number"));
            i = end;
            prev_dot = false;
            continue;
        }
        if is_ident_start(b) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_cont(bytes[i]) {
                i += 1;
            }
            let word = &src[start..i];
            let next_non_ws = skip_ws_bytes(bytes, i);
            let is_call = next_non_ws < bytes.len() && bytes[next_non_ws] == b'(';
            let scope = match word {
                "const" | "let" | "var" | "function" | "return" | "if" | "else" | "for"
                | "while" | "do" | "switch" | "case" | "default" | "break" | "continue"
                | "try" | "catch" | "finally" | "throw" | "new" | "typeof" | "instanceof"
                | "in" | "of" | "async" | "await" | "class" | "extends" | "import" | "export"
                | "from" | "as" | "this" | "super" | "void" | "delete" | "yield" | "static" => {
                    Some("keyword")
                }
                "true" | "false" => Some("boolean"),
                "null" | "undefined" | "NaN" | "Infinity" => Some("constant"),
                "pm" | "console" | "JSON" | "Math" | "Date" | "Array" | "Object" | "Promise"
                | "URL" | "RegExp" | "Buffer" | "Error" | "Map" | "Set" | "fetch" | "Response"
                | "Headers" => Some("type"),
                _ if is_call => Some("function"),
                _ if prev_dot => Some("property"),
                _ => None,
            };
            if let Some(s) = scope {
                out.push((start..i, s));
            }
            prev_dot = false;
            continue;
        }
        if b == b'.' {
            out.push((i..i + 1, "punctuation.delimiter"));
            i += 1;
            prev_dot = true;
            continue;
        }
        prev_dot = false;
        match b {
            b'{' | b'}' | b'[' | b']' | b'(' | b')' => {
                out.push((i..i + 1, "punctuation.bracket"));
                i += 1;
            }
            b',' | b';' => {
                out.push((i..i + 1, "punctuation.delimiter"));
                i += 1;
            }
            b'=' | b'!' | b'<' | b'>' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'?'
            | b':' => {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && i - start < 3
                    && matches!(bytes[i], b'=' | b'>' | b'&' | b'|' | b'?')
                {
                    i += 1;
                }
                out.push((start..i, "operator"));
            }
            _ => {
                i = if b.is_ascii() { i + 1 } else { advance_utf8(src, i) };
            }
        }
    }

    out
}

fn lex_graphql(src: &str) -> Vec<(Range<usize>, &'static str)> {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(src.len() / 8 + 4);
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'#' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push((start..i, "comment"));
            continue;
        }
        if src[i..].starts_with("\"\"\"") {
            let start = i;
            let end = src[i + 3..]
                .find("\"\"\"")
                .map_or(src.len(), |off| i + 3 + off + 3);
            out.push((start..end, "string"));
            i = end;
            continue;
        }
        if b == b'"' {
            i = emit_quoted_with_escapes(src, i, b'"', false, &mut out);
            continue;
        }
        if (b == b'$' || b == b'@') && i + 1 < bytes.len() && bytes[i + 1].is_ascii_alphabetic() {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push((start..i, if b == b'$' { "variable" } else { "attribute" }));
            continue;
        }
        if b.is_ascii_digit() || (b == b'-' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit()) {
            let end = scan_number(bytes, i);
            out.push((i..end, "number"));
            i = end;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &src[start..i];
            let next_non_ws = skip_ws_bytes(bytes, i);
            let before_colon = next_non_ws < bytes.len() && bytes[next_non_ws] == b':';
            let scope = match word {
                "query" | "mutation" | "subscription" | "fragment" | "on" | "type"
                | "interface" | "union" | "enum" | "input" | "scalar" | "extend" | "schema"
                | "implements" | "directive" | "repeatable" => Some("keyword"),
                "true" | "false" => Some("boolean"),
                "null" => Some("constant"),
                _ if before_colon => Some("property"),
                _ if word.as_bytes()[0].is_ascii_uppercase() => Some("type"),
                _ => None,
            };
            if let Some(s) = scope {
                out.push((start..i, s));
            }
            continue;
        }
        match b {
            b'{' | b'}' | b'[' | b']' | b'(' | b')' => {
                out.push((i..i + 1, "punctuation.bracket"));
                i += 1;
            }
            b':' | b',' | b'!' | b'=' => {
                out.push((i..i + 1, "operator"));
                i += 1;
            }
            _ => {
                i = if b.is_ascii() { i + 1 } else { advance_utf8(src, i) };
            }
        }
    }

    out
}

fn lex_sql(src: &str) -> Vec<(Range<usize>, &'static str)> {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(src.len() / 8 + 4);
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push((start..i, "comment"));
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i = if bytes[i].is_ascii() { i + 1 } else { advance_utf8(src, i) };
            }
            i = (i + 2).min(bytes.len());
            out.push((start..i, "comment"));
            continue;
        }
        if b == b'\'' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'\'' {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i = if bytes[i].is_ascii() { i + 1 } else { advance_utf8(src, i) };
            }
            out.push((start..i, "string"));
            continue;
        }
        if b == b'"' || b == b'`' {
            let quote = b;
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != quote {
                i = if bytes[i].is_ascii() { i + 1 } else { advance_utf8(src, i) };
            }
            if i < bytes.len() {
                i += 1;
            }
            out.push((start..i, "property"));
            continue;
        }
        if (b == b':' || b == b'$')
            && i + 1 < bytes.len()
            && (bytes[i + 1].is_ascii_alphanumeric() || bytes[i + 1] == b'_')
        {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push((start..i, "variable"));
            continue;
        }
        if b.is_ascii_digit() {
            let end = scan_number(bytes, i);
            out.push((i..end, "number"));
            i = end;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let lower = src[start..i].to_ascii_lowercase();
            let next_non_ws = skip_ws_bytes(bytes, i);
            let is_call = next_non_ws < bytes.len() && bytes[next_non_ws] == b'(';
            let scope = match lower.as_str() {
                "select" | "from" | "where" | "insert" | "into" | "values" | "update" | "set"
                | "delete" | "create" | "alter" | "drop" | "table" | "index" | "view" | "with"
                | "as" | "join" | "inner" | "left" | "right" | "full" | "outer" | "cross"
                | "on" | "using" | "and" | "or" | "not" | "in" | "is" | "like" | "ilike"
                | "between" | "exists" | "case" | "when" | "then" | "else" | "end" | "group"
                | "by" | "having" | "order" | "asc" | "desc" | "limit" | "offset" | "distinct"
                | "union" | "all" | "intersect" | "except" | "cast" | "returning" | "explain"
                | "analyze" | "begin" | "commit" | "rollback" | "grant" | "revoke" | "primary"
                | "key" | "foreign" | "references" | "default" | "unique" | "check" | "over"
                | "partition" | "window" | "qualify" => Some("keyword"),
                "true" | "false" => Some("boolean"),
                "null" => Some("constant"),
                _ if is_call => Some("function"),
                _ => None,
            };
            if let Some(s) = scope {
                out.push((start..i, s));
            }
            continue;
        }
        match b {
            b'(' | b')' | b'[' | b']' => {
                out.push((i..i + 1, "punctuation.bracket"));
                i += 1;
            }
            b',' | b';' => {
                out.push((i..i + 1, "punctuation.delimiter"));
                i += 1;
            }
            b'=' | b'!' | b'<' | b'>' | b'+' | b'-' | b'*' | b'/' | b'%' | b'|' => {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && i - start < 2
                    && matches!(bytes[i], b'=' | b'>' | b'|')
                {
                    i += 1;
                }
                out.push((start..i, "operator"));
            }
            _ => {
                i = if b.is_ascii() { i + 1 } else { advance_utf8(src, i) };
            }
        }
    }

    out
}

fn lex_shell(src: &str) -> Vec<(Range<usize>, &'static str)> {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(src.len() / 8 + 4);
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'#' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push((start..i, "comment"));
            continue;
        }
        if b == b'\'' || b == b'"' {
            i = emit_quoted_with_escapes(src, i, b, false, &mut out);
            continue;
        }
        if b == b'$' {
            let start = i;
            i += 1;
            if i < bytes.len() && bytes[i] == b'{' {
                i += 1;
                while i < bytes.len() && bytes[i] != b'}' && bytes[i] != b'\n' {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b'}' {
                    i += 1;
                }
            } else {
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
            }
            out.push((start..i, "variable"));
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'-') {
            let start = i;
            i += 1;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
                i += 1;
            }
            out.push((start..i, "attribute"));
            continue;
        }
        if b == b'\\' || b == b'|' {
            out.push((i..i + 1, "operator"));
            i += 1;
            continue;
        }
        if b == b'&' && i + 1 < bytes.len() && bytes[i + 1] == b'&' {
            out.push((i..i + 2, "operator"));
            i += 2;
            continue;
        }
        if src[i..].starts_with("http://") || src[i..].starts_with("https://") {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            out.push((start..i, "link_uri"));
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-')) {
                i += 1;
            }
            if matches!(&src[start..i], "curl" | "http" | "https") {
                out.push((start..i, "function"));
            }
            continue;
        }
        i = if b.is_ascii() { i + 1 } else { advance_utf8(src, i) };
    }

    out
}

#[derive(Clone, Copy)]
enum LangFlavor {
    Rust,
    Go,
}

fn lex_c_like(src: &str, flavor: LangFlavor) -> Vec<(Range<usize>, &'static str)> {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(src.len() / 8 + 4);
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push((start..i, "comment"));
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i = if bytes[i].is_ascii() { i + 1 } else { advance_utf8(src, i) };
            }
            i = (i + 2).min(bytes.len());
            out.push((start..i, "comment"));
            continue;
        }
        if b == b'"' || b == b'`' {
            i = emit_quoted_with_escapes(src, i, b, b == b'`', &mut out);
            continue;
        }
        if b == b'#' && matches!(flavor, LangFlavor::Rust) && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            let start = i;
            while i < bytes.len() && bytes[i] != b']' && bytes[i] != b'\n' {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b']' {
                i += 1;
            }
            out.push((start..i, "attribute"));
            continue;
        }
        if b.is_ascii_digit() {
            let end = scan_number(bytes, i);
            out.push((i..end, "number"));
            i = end;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'!') {
                i += 1;
            }
            let word = &src[start..i];
            let next_non_ws = skip_ws_bytes(bytes, i);
            let is_call = next_non_ws < bytes.len() && bytes[next_non_ws] == b'(';
            let is_kw = match flavor {
                LangFlavor::Rust => matches!(
                    word,
                    "let" | "mut" | "fn" | "pub" | "use" | "mod" | "struct" | "enum" | "impl"
                        | "match" | "if" | "else" | "for" | "while" | "loop" | "return" | "async"
                        | "await" | "move" | "const" | "static" | "where" | "in" | "as" | "ref"
                        | "type" | "trait" | "self" | "Self"
                ),
                LangFlavor::Go => matches!(
                    word,
                    "package" | "import" | "func" | "var" | "const" | "type" | "struct"
                        | "interface" | "if" | "else" | "for" | "range" | "return" | "defer"
                        | "go" | "chan" | "select" | "switch" | "case" | "default" | "map"
                ),
            };
            let scope = if is_kw {
                Some("keyword")
            } else if matches!(word, "true" | "false") {
                Some("boolean")
            } else if matches!(word, "None" | "Some" | "Ok" | "Err" | "nil") {
                Some("constant")
            } else if is_call {
                Some("function")
            } else if word.as_bytes()[0].is_ascii_uppercase() {
                Some("type")
            } else {
                None
            };
            if let Some(s) = scope {
                out.push((start..i, s));
            }
            continue;
        }
        match b {
            b'{' | b'}' | b'[' | b']' | b'(' | b')' => {
                out.push((i..i + 1, "punctuation.bracket"));
                i += 1;
            }
            _ => {
                i = if b.is_ascii() { i + 1 } else { advance_utf8(src, i) };
            }
        }
    }

    out
}

fn lex_python(src: &str) -> Vec<(Range<usize>, &'static str)> {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(src.len() / 8 + 4);
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'#' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push((start..i, "comment"));
            continue;
        }
        if b == b'"' || b == b'\'' {
            i = emit_quoted_with_escapes(src, i, b, false, &mut out);
            continue;
        }
        if b == b'@' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.') {
                i += 1;
            }
            out.push((start..i, "attribute"));
            continue;
        }
        if b.is_ascii_digit() {
            let end = scan_number(bytes, i);
            out.push((i..end, "number"));
            i = end;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &src[start..i];
            let next_non_ws = skip_ws_bytes(bytes, i);
            let is_call = next_non_ws < bytes.len() && bytes[next_non_ws] == b'(';
            let scope = match word {
                "import" | "from" | "as" | "def" | "class" | "return" | "if" | "elif" | "else"
                | "for" | "while" | "in" | "and" | "or" | "not" | "is" | "with" | "try"
                | "except" | "finally" | "raise" | "lambda" | "async" | "await" | "pass" => {
                    Some("keyword")
                }
                "True" | "False" => Some("boolean"),
                "None" => Some("constant"),
                _ if is_call => Some("function"),
                _ => None,
            };
            if let Some(s) = scope {
                out.push((start..i, s));
            }
            continue;
        }
        match b {
            b'{' | b'}' | b'[' | b']' | b'(' | b')' => {
                out.push((i..i + 1, "punctuation.bracket"));
                i += 1;
            }
            _ => {
                i = if b.is_ascii() { i + 1 } else { advance_utf8(src, i) };
            }
        }
    }

    out
}

// ============================================================================
// Lightweight O(N) HTML/XML Indenter
// ============================================================================

fn pretty_format_markup(src: &str) -> String {
    let mut out = String::with_capacity(src.len() + src.len() / 6);
    let mut rest = src;
    let mut depth = 0usize;
    let mut raw_tag: Option<&'static str> = None;

    while !rest.is_empty() {
        if let Some(tag) = raw_tag {
            let close_pat = format!("</{tag}");
            if let Some(idx) = find_ascii_case_insensitive(rest, &close_pat) {
                out.push_str(&rest[..idx]);
                rest = &rest[idx..];
                raw_tag = None;
                continue;
            }
            out.push_str(rest);
            break;
        }

        let Some(lt) = rest.find('<') else {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                push_indent(&mut out, depth);
                out.push_str(trimmed);
                out.push('\n');
            }
            break;
        };

        let text = rest[..lt].trim();
        if !text.is_empty() {
            push_indent(&mut out, depth);
            out.push_str(text);
            out.push('\n');
        }
        rest = &rest[lt..];

        let tag_end = if rest.starts_with("<!--") {
            rest.find("-->").map_or(rest.len(), |i| i + 3)
        } else if rest.starts_with("<![CDATA[") {
            rest.find("]]>").map_or(rest.len(), |i| i + 3)
        } else {
            find_tag_end(rest)
        };
        let token = &rest[..tag_end];
        rest = &rest[tag_end..];

        if token.starts_with("</") {
            depth = depth.saturating_sub(1);
            push_indent(&mut out, depth);
            out.push_str(token.trim());
            out.push('\n');
        } else if token.starts_with("<!") || token.starts_with("<?") {
            push_indent(&mut out, depth);
            out.push_str(token.trim());
            out.push('\n');
        } else {
            push_indent(&mut out, depth);
            out.push_str(token.trim());
            out.push('\n');

            let tag_name = extract_tag_name(token);
            let self_closing = token.trim_end().ends_with("/>") || is_html_void_tag(&tag_name);
            if !self_closing {
                match tag_name.as_str() {
                    "pre" => raw_tag = Some("pre"),
                    "code" => raw_tag = Some("code"),
                    "script" => raw_tag = Some("script"),
                    "style" => raw_tag = Some("style"),
                    _ => {}
                }
                depth = (depth + 1).min(MAX_MARKUP_INDENT);
            }
        }
    }

    out.trim_end_matches('\n').to_string()
}

fn push_indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn find_tag_end(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut i = 1usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return i + 1,
            None => {}
        }
        i = if b.is_ascii() { i + 1 } else { advance_utf8(s, i) };
    }
    s.len()
}

fn extract_tag_name(token: &str) -> String {
    let trimmed = token.strip_prefix('<').unwrap_or(token);
    trimmed
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
        .map(|b| (b as char).to_ascii_lowercase())
        .collect()
}

fn is_html_void_tag(name: &str) -> bool {
    matches!(
        name,
        "area" | "base" | "br" | "col" | "embed" | "hr" | "img" | "input" | "link" | "meta"
            | "param" | "source" | "track" | "wbr"
    )
}

fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let nb = needle.as_bytes();
    let hb = haystack.as_bytes();
    for i in 0..=(hb.len() - nb.len()) {
        if haystack.is_char_boundary(i) && hb[i..i + nb.len()].eq_ignore_ascii_case(nb) {
            return Some(i);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct TestResolver;
    impl HighlightStyleResolver for TestResolver {
        fn style(&self, name: &str) -> Option<HighlightStyle> {
            let weight = match name {
                "keyword" | "tag" => FontWeight::BOLD,
                "property" | "attribute" => FontWeight::MEDIUM,
                "string" | "string.escape" | "number" | "boolean" | "constant" | "comment" => {
                    FontWeight::NORMAL
                }
                _ => return None,
            };
            Some(HighlightStyle {
                font_weight: Some(weight),
                ..Default::default()
            })
        }
    }

    fn assert_valid_spans(src: &str, spans: &[(Range<usize>, &'static str)]) {
        let mut prev_end = 0usize;
        for (r, _) in spans {
            assert!(r.start <= r.end, "inverted range {r:?}");
            assert!(r.end <= src.len(), "range out of bounds {r:?} len={}", src.len());
            assert!(src.is_char_boundary(r.start), "bad start boundary {r:?}");
            assert!(src.is_char_boundary(r.end), "bad end boundary {r:?}");
            assert!(r.start >= prev_end, "overlapping spans {prev_end} > {}", r.start);
            prev_end = r.end;
        }
    }

    #[test]
    fn json_lexer_distinguishes_keys_strings_escapes_and_primitives() {
        let src = r#"{"name": "hi\nworld", "count": 42, "ok": true, "empty": null}"#;
        let spans = lex_json(src);
        assert_valid_spans(src, &spans);
        assert!(spans.iter().any(|(r, s)| &src[r.clone()] == r#""name""# && *s == "property"));
        assert!(spans.iter().any(|(r, s)| &src[r.clone()] == r#"\n"# && *s == "string.escape"));
        assert!(spans.iter().any(|(r, s)| &src[r.clone()] == "42" && *s == "number"));
        assert!(spans.iter().any(|(r, s)| &src[r.clone()] == "true" && *s == "boolean"));
        assert!(spans.iter().any(|(r, s)| &src[r.clone()] == "null" && *s == "constant"));
    }

    #[test]
    fn all_lexers_emit_sorted_non_overlapping_utf8_safe_spans() {
        let samples = [
            (SyntaxLang::Json, r#"{"halo": "こんにちは 🚀", "n": -3.14e+2}"#),
            (SyntaxLang::Html, "<!DOCTYPE html><html><!-- hi --><body class=\"main\">café &amp; tea</body></html>"),
            (SyntaxLang::Xml, "<?xml version=\"1.0\"?><root><![CDATA[a<b]]></root>"),
            (SyntaxLang::JavaScript, "const x = pm.response.json();\n// café\nconsole.log(`ok ${x}`);"),
            (SyntaxLang::Graphql, "query GetUser($id: ID!) { user(id: $id) { name } }"),
            (SyntaxLang::Sql, "SELECT count(*) FROM users WHERE name = 'café' AND id = :id -- 日本語"),
            (SyntaxLang::Shell, "curl -X POST https://api.example.com/v1 -H 'Accept: */*'"),
            (SyntaxLang::Rust, "#[test]\nlet r = reqwest::Client::new().get(\"https://a.test\");"),
            (SyntaxLang::Go, "package main\nfunc main() { http.Get(\"https://a.test\") }"),
            (SyntaxLang::Python, "import requests\nresp = requests.get('https://a.test', timeout=10)"),
        ];
        for (lang, src) in samples {
            let spans = tokenize(src, lang);
            assert_valid_spans(src, &spans);
            assert!(!spans.is_empty(), "expected tokens for {lang:?}");
        }
    }

    #[test]
    fn highlighter_covers_small_and_large_docs_without_gaps() {
        let resolver = TestResolver;

        let small = r#"{"a": 1, "b": "hello"}"#;
        let small_rope = Rope::from(small);
        let mut small_hl = QdxInputHighlighter::new(SyntaxLang::Json, "json");
        small_hl.cached_spans = lex_json(small);
        small_hl.rope = small_rope.clone();
        small_hl.cached_full = true;
        let runs = small_hl.styles(&(0..small.len()), &resolver);
        assert_eq!(runs.first().unwrap().0.start, 0);
        assert_eq!(runs.last().unwrap().0.end, small.len());
        for w in runs.windows(2) {
            assert_eq!(w[0].0.end, w[1].0.start);
        }

        // Large document > FULL_CACHE_MAX_BYTES triggers viewport-scoped lexing.
        let mut large = String::from("[\n");
        while large.len() <= FULL_CACHE_MAX_BYTES + 1024 {
            large.push_str("  {\"key\": \"value\", \"n\": 123},\n");
        }
        large.push_str("  {\"end\": true}\n]");
        let mut large_hl = QdxInputHighlighter::new(SyntaxLang::Json, "json");
        large_hl.rope = Rope::from(large.as_str());
        large_hl.cached_full = false;
        let range = 100..250;
        let runs = large_hl.styles(&range, &resolver);
        assert_eq!(runs.first().unwrap().0.start, range.start);
        assert_eq!(runs.last().unwrap().0.end, range.end);
        for w in runs.windows(2) {
            assert_eq!(w[0].0.end, w[1].0.start);
        }
    }

    #[test]
    fn template_var_scanner_colors_resolved_and_unresolved_vars() {
        let mut env = BTreeMap::new();
        env.insert("baseUrl".to_string(), "https://api.example.com".to_string());
        let vars = VariableContext {
            environment: env,
            ..VariableContext::default()
        };
        let url = "{{baseUrl}}/v1/{{missingVar}}?id={{$guid}}\n{{broken";
        let spans = scan_template_var_spans(url, &vars);
        assert_eq!(spans.len(), 3);
        assert_eq!((&url[spans[0].0.clone()], spans[0].1), ("{{baseUrl}}", true));
        assert_eq!((&url[spans[1].0.clone()], spans[1].1), ("{{missingVar}}", false));
        assert_eq!((&url[spans[2].0.clone()], spans[2].1), ("{{$guid}}", true));
    }

    #[test]
    fn response_format_detection_and_formatting_bounds() {
        assert_eq!(
            detect_response_format(Some("application/json; charset=utf-8"), "{}"),
            ResponseFormat::Json
        );
        assert_eq!(
            detect_response_format(Some("text/html"), "<p>hi</p>"),
            ResponseFormat::Html
        );
        assert_eq!(
            detect_response_format(None, "  <!DOCTYPE html><html><body>Hi</body></html>"),
            ResponseFormat::Html
        );
        assert_eq!(
            detect_response_format(None, r#"{"a":1}"#),
            ResponseFormat::Json
        );
        assert_eq!(
            detect_response_format(Some("text/plain"), "hello world"),
            ResponseFormat::Text
        );

        let pretty_json = pretty_format_body(r#"{"a":1}"#, ResponseFormat::Json);
        assert!(pretty_json.contains('\n'));

        let pretty_html = pretty_format_body(
            "<div><meta charset=\"utf-8\"><p>hello</p><pre>keep  spaces</pre></div>",
            ResponseFormat::Html,
        );
        assert!(pretty_html.contains("  <p>"));
        assert!(pretty_html.contains("keep  spaces"));

        assert_eq!(
            text_preview_body(r#""line1\nline2""#, ResponseFormat::Json),
            "line1\nline2"
        );

        let huge = format!("{}é", "a".repeat(MAX_HTML_PREVIEW_BYTES));
        let (trimmed, truncated) = html_preview_body(&huge);
        assert!(truncated);
        assert!(trimmed.len() <= MAX_HTML_PREVIEW_BYTES);
    }
}
