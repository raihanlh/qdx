//! OpenAPI 3.0 / 3.1 import (JSON and YAML).
//!
//! Maps `paths` operations into folders by first tag, extracts `servers[0].url` as the
//! `baseUrl` collection variable, resolves path/query/header parameters and
//! `securitySchemes` (`bearer`, `basic`, `apiKey`, `oauth2`), and synthesizes example
//! JSON request bodies from inline schemas with bounded `$ref` resolution.

use std::collections::BTreeMap;

use serde_json::{Map, Value};
use uuid::Uuid;

use crate::error::{ApiError, Result};
use crate::model::{
    ApiKeyLocation, ApiRequestSpec, AuthConfig, BodySpec, Collection, CollectionTree, EnvVariable,
    Folder, HttpMethod, ImportCompatibilityWarning, KeyValueRow, OAuth2GrantType, RawBodyLanguage,
};

/// Maximum `$ref` resolution depth when synthesizing example bodies.
const MAX_REF_DEPTH: usize = 6;
const MAX_EXAMPLE_NODES: usize = 4_096;

/// HTTP methods considered for import from `paths` entries, in mapping order.
const PATH_METHODS: &[(&str, HttpMethod)] = &[
    ("get", HttpMethod::Get),
    ("put", HttpMethod::Put),
    ("post", HttpMethod::Post),
    ("delete", HttpMethod::Delete),
    ("patch", HttpMethod::Patch),
    ("head", HttpMethod::Head),
    ("options", HttpMethod::Options),
];

/// Parses an OpenAPI 3.0 / 3.1 document (JSON or YAML) into a [`CollectionTree`].
///
/// `collection_name_override` replaces the `info.title` when set. Compatibility issues
/// (unknown schema shapes, unresolved refs, unsupported security types) are reported as
/// [`ImportCompatibilityWarning`]s instead of failing the whole import.
pub fn parse_openapi_str(
    input: &str,
    collection_name_override: Option<&str>,
) -> Result<(CollectionTree, Vec<ImportCompatibilityWarning>)> {
    let doc = parse_document(input)?;
    let mut warnings = Vec::new();

    // Version gate: only OpenAPI 3.x is supported.
    let version = doc
        .get("openapi")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if version.is_empty() {
        if doc.get("swagger").and_then(Value::as_str) == Some("2.0") {
            return Err(ApiError::Import(
                "OpenAPI 2.0 (Swagger) documents are not supported; convert to OpenAPI 3 first"
                    .into(),
            ));
        }
        return Err(ApiError::Import(
            "not an OpenAPI document: missing 'openapi' version field".into(),
        ));
    }
    if !version.starts_with("3.") {
        return Err(ApiError::Import(format!(
            "unsupported OpenAPI version '{version}' (expected 3.0.x or 3.1.x)"
        )));
    }

    let collection_name = collection_name_override
        .map(str::to_string)
        .or_else(|| {
            doc.pointer("/info/title")
                .and_then(Value::as_str)
                .map(String::from)
        })
        .unwrap_or_else(|| "Imported API".to_string());
    let description = doc
        .pointer("/info/description")
        .and_then(Value::as_str)
        .map(String::from);

    let schemas = collect_schemas(&doc);

    // Collection-level auth from the root `security` requirement.
    let collection_auth = match doc.get("security") {
        Some(Value::Array(requirements)) if !requirements.is_empty() => {
            resolve_security_requirement(
                requirements.first(),
                &doc,
                &collection_name,
                &mut warnings,
            )
            .unwrap_or(AuthConfig::Inherit)
        }
        _ => AuthConfig::Inherit,
    };

    // `servers[0].url` becomes the `baseUrl` collection variable.
    let mut variables = Vec::new();
    let server_base = extract_server_base(&doc, &collection_name, &mut warnings);
    match server_base.as_deref() {
        Some(base) => variables.push(EnvVariable::plain("baseUrl", base)),
        None => {
            variables.push(EnvVariable::plain("baseUrl", ""));
            push_warning(
                &mut warnings,
                &collection_name,
                "no servers[0].url found; requests use the {{baseUrl}} variable, which must be filled in",
            );
        }
    }
    if let Some(api_version) = doc.pointer("/info/version").and_then(Value::as_str) {
        variables.push(EnvVariable::plain("apiVersion", api_version));
    }

    let mut folders: Vec<Folder> = Vec::new();
    let mut folder_index: BTreeMap<String, String> = BTreeMap::new();
    let mut requests: Vec<ApiRequestSpec> = Vec::new();

    let empty = Map::new();
    let paths = doc.get("paths").and_then(Value::as_object).unwrap_or(&empty);
    for (path, path_item) in paths {
        let Some(path_item) = path_item.as_object() else {
            push_warning(&mut warnings, path, "path entry is not an object; skipped");
            continue;
        };
        for (method_key, method) in PATH_METHODS.iter() {
            let Some(operation) = path_item.get(*method_key) else {
                continue;
            };
            let Some(operation) = operation.as_object() else {
                push_warning(
                    &mut warnings,
                    path,
                    format!("{method_key} operation is not an object; skipped"),
                );
                continue;
            };

            let tag = operation
                .get("tags")
                .and_then(Value::as_array)
                .and_then(|tags| tags.first())
                .and_then(Value::as_str)
                .unwrap_or("Default");

            let folder_id = folder_index.entry(tag.to_string()).or_insert_with(|| {
                let id = Uuid::new_v4().to_string();
                folders.push(Folder {
                    id: id.clone(),
                    name: tag.to_string(),
                    sort_order: folders.len() as i64,
                    ..Folder::default()
                });
                id
            });

            let fallback_name = format!("{method_key} {path}");
            let name = operation
                .get("summary")
                .and_then(Value::as_str)
                .or(operation.get("operationId").and_then(Value::as_str))
                .unwrap_or(fallback_name.as_str())
                .to_string();

            let description = operation
                .get("description")
                .and_then(Value::as_str)
                .map(String::from);
            if operation.get("deprecated").and_then(Value::as_bool) == Some(true) {
                push_warning(&mut warnings, &name, "operation is marked deprecated");
            }

            let url = build_request_url(server_base.as_deref(), path);
            let mut params = Vec::new();
            let mut headers = Vec::new();
            collect_parameters(
                path_item.get("parameters"),
                operation.get("parameters"),
                &mut params,
                &mut headers,
                &mut warnings,
                &name,
            );

            let body =
                build_request_body(operation.get("requestBody"), &schemas, &mut warnings, &name);

            // Operation-level security overrides the collection requirement; an explicit
            // empty array means "no auth for this operation".
            let auth = match operation.get("security") {
                Some(Value::Array(requirements)) => resolve_security_requirement(
                    requirements.first(),
                    &doc,
                    &name,
                    &mut warnings,
                )
                .unwrap_or(AuthConfig::NoAuth),
                _ => AuthConfig::Inherit,
            };

            requests.push(ApiRequestSpec {
                id: Uuid::new_v4().to_string(),
                folder_id: Some(folder_id.clone()),
                name,
                description,
                method: method.clone(),
                url,
                params,
                headers,
                auth,
                body,
                sort_order: requests.len() as i64,
                ..ApiRequestSpec::default()
            });
        }
    }

    let collection = Collection {
        name: collection_name,
        description,
        auth: collection_auth,
        variables,
        ..Collection::default()
    };
    // Propagate the collection id onto folders and requests now that it exists.
    let collection_id = collection.id.clone();
    for folder in &mut folders {
        folder.collection_id = collection_id.clone();
    }
    for request in &mut requests {
        request.collection_id = collection_id.clone();
    }

    Ok((
        CollectionTree {
            collection,
            folders,
            requests,
        },
        warnings,
    ))
}

// ---------------------------------------------------------------------------
// Document parsing helpers
// ---------------------------------------------------------------------------

/// Parses the input as JSON first, then as YAML for OpenAPI 3.0/3.1 documents.
fn parse_document(input: &str) -> Result<Value> {
    if let Ok(value) = serde_json::from_str::<Value>(input) {
        return Ok(value);
    }
    let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(input).map_err(|err| {
        ApiError::Import(format!("input is neither valid JSON nor valid YAML: {err}"))
    })?;
    serde_json::to_value(yaml)
        .map_err(|err| ApiError::Import(format!("unsupported YAML content: {err}")))
}

/// Collects `#/components/schemas/*` and legacy `#/definitions/*` targets for `$ref` resolution.
fn collect_schemas(doc: &Value) -> BTreeMap<String, Value> {
    let mut schemas = BTreeMap::new();
    if let Some(component_schemas) = doc.pointer("/components/schemas").and_then(Value::as_object)
    {
        for (name, schema) in component_schemas {
            schemas.insert(name.clone(), schema.clone());
        }
    }
    if let Some(definitions) = doc.get("definitions").and_then(Value::as_object) {
        for (name, schema) in definitions {
            schemas.entry(name.clone()).or_insert_with(|| schema.clone());
        }
    }
    schemas
}

/// Returns `servers[0].url` with `{var}` placeholders substituted from server variable
/// defaults (falling back to `{{var}}` qdx templates when no default is declared).
fn extract_server_base(
    doc: &Value,
    collection_name: &str,
    warnings: &mut Vec<ImportCompatibilityWarning>,
) -> Option<String> {
    let server = doc
        .get("servers")?
        .as_array()?
        .first()?
        .get("url")?
        .as_str()?;
    let variables = doc
        .get("servers")
        .and_then(Value::as_array)
        .and_then(|servers| servers.first())
        .and_then(|server| server.get("variables"))
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let mut out = String::with_capacity(server.len());
    let mut chars = server.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '{' {
            out.push(c);
            continue;
        }
        let mut name = String::new();
        let mut closed = false;
        for inner in chars.by_ref() {
            if inner == '}' {
                closed = true;
                break;
            }
            name.push(inner);
        }
        if !closed || name.is_empty() {
            push_warning(
                warnings,
                collection_name,
                format!("server URL contains an unterminated placeholder: {server}"),
            );
            out.push('{');
            out.push_str(&name);
            continue;
        }
        if let Some(default) = variables
            .get(&name)
            .and_then(|variable| variable.get("default"))
            .and_then(Value::as_str)
        {
            out.push_str(default);
        } else {
            // Keep it addressable as a qdx template variable.
            out.push_str("{{");
            out.push_str(&name);
            out.push_str("}}");
            push_warning(
                warnings,
                collection_name,
                format!("server variable '{{{name}}}' has no default; define it in the environment"),
            );
        }
    }
    Some(out)
}

/// Joins the server base (or the `{{baseUrl}}` variable when no servers are declared)
/// with the OpenAPI path template, rewriting `{param}` placeholders as `{{param}}`.
fn build_request_url(server_base: Option<&str>, path: &str) -> String {
    let template = openapi_path_to_template(path);
    match server_base {
        Some(base) => {
            let mut url = base.trim_end_matches('/').to_string();
            if !template.starts_with('/') {
                url.push('/');
            }
            url.push_str(&template);
            url
        }
        None => format!("{{{{baseUrl}}}}/{}", template.trim_start_matches('/')),
    }
}

/// Rewrites `{param}` path placeholders as `{{param}}` qdx templates.
fn openapi_path_to_template(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 8);
    let mut in_placeholder = false;
    for c in path.chars() {
        match c {
            '{' if !in_placeholder => {
                in_placeholder = true;
                out.push_str("{{");
            }
            '}' if in_placeholder => {
                in_placeholder = false;
                out.push_str("}}");
            }
            c => out.push(c),
        }
    }
    out
}

/// Merges path-level and operation-level parameters (operation entries override by
/// `in` + `name`) into query-param and header rows.
fn collect_parameters(
    path_level: Option<&Value>,
    operation_level: Option<&Value>,
    params: &mut Vec<KeyValueRow>,
    headers: &mut Vec<KeyValueRow>,
    warnings: &mut Vec<ImportCompatibilityWarning>,
    request_name: &str,
) {
    let mut seen: Vec<(String, String)> = Vec::new();
    for source in [path_level, operation_level] {
        let Some(entries) = source.and_then(Value::as_array) else {
            continue;
        };
        for parameter in entries {
            let location = parameter
                .get("in")
                .and_then(Value::as_str)
                .unwrap_or("query")
                .to_string();
            let name = parameter
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if name.is_empty() {
                push_warning(warnings, request_name, "parameter without a name; skipped");
                continue;
            }
            if seen.contains(&(location.clone(), name.clone())) {
                continue; // the operation-level override already handled this one
            }
            seen.push((location.clone(), name.clone()));

            let required = parameter.get("required").and_then(Value::as_bool) == Some(true);
            let mut description = parameter
                .get("description")
                .and_then(Value::as_str)
                .map(String::from)
                .unwrap_or_default();
            if required && !description.is_empty() {
                description = format!("[required] {description}");
            } else if required {
                description = "[required]".to_string();
            }

            match location.as_str() {
                "query" => {
                    let mut row = KeyValueRow::new(name.clone(), parameter_example(parameter));
                    row.description = non_empty(&description);
                    params.push(row);
                }
                "header" => {
                    let mut row = KeyValueRow::new(name.clone(), parameter_example(parameter));
                    row.description = non_empty(&description);
                    headers.push(row);
                }
                "path" => {
                    // Already represented as {{name}} in the URL template.
                }
                "cookie" => push_warning(
                    warnings,
                    request_name,
                    format!("cookie parameter '{name}' is not mapped; enable the cookie jar or add it as a header"),
                ),
                other => push_warning(
                    warnings,
                    request_name,
                    format!("unsupported parameter location '{other}' for '{name}'; skipped"),
                ),
            }
        }
    }
}

/// Best-effort scalar example value for a parameter (example > default > schema
/// example > schema default > enum[0] > empty).
fn parameter_example(parameter: &Value) -> String {
    value_to_example_string(parameter).unwrap_or_default()
}

fn value_to_example_string(value: &Value) -> Option<String> {
    for key in ["example", "default"] {
        if let Some(v) = value.get(key)
            && let Some(s) = scalar_to_string(v)
        {
            return Some(s);
        }
    }
    let schema = value.get("schema")?;
    for key in ["example", "default", "const"] {
        if let Some(v) = schema.get(key)
            && let Some(s) = scalar_to_string(v)
        {
            return Some(s);
        }
    }
    schema
        .get("enum")
        .and_then(Value::as_array)
        .and_then(|values| values.first())
        .and_then(scalar_to_string)
}

fn scalar_to_string(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn non_empty(value: &str) -> Option<String> {
    if value.trim().is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

// ---------------------------------------------------------------------------
// Request body synthesis
// ---------------------------------------------------------------------------

/// Builds a [`BodySpec`] from an OpenAPI `requestBody`, synthesizing example content
/// from schemas.
fn build_request_body(
    request_body: Option<&Value>,
    schemas: &BTreeMap<String, Value>,
    warnings: &mut Vec<ImportCompatibilityWarning>,
    request_name: &str,
) -> BodySpec {
    let Some(content) = request_body
        .and_then(|rb| rb.get("content"))
        .and_then(Value::as_object)
    else {
        return BodySpec::None;
    };

    // Preference order: JSON, urlencoded, multipart, text, then anything else.
    let json_entry = content.iter().find(|(mt, _)| mt.contains("json"));
    let urlencoded_entry = content
        .iter()
        .find(|(mt, _)| mt.contains("x-www-form-urlencoded"));
    let multipart_entry = content.iter().find(|(mt, _)| mt.contains("multipart"));
    let text_entry = content.iter().find(|(mt, _)| mt.starts_with("text/"));

    if let Some((media_type, entry)) = json_entry {
        let example = synthesize_example_bounded(
            entry.get("schema"),
            schemas,
            warnings,
            request_name,
        );
        if example.is_null() {
            push_warning(
                warnings,
                request_name,
                format!("could not synthesize an example body for '{media_type}'"),
            );
            return BodySpec::None;
        }
        let content = serde_json::to_string_pretty(&example).unwrap_or_else(|_| "{}".into());
        return BodySpec::Raw {
            content,
            language: RawBodyLanguage::Json,
        };
    }

    if let Some((_, entry)) = urlencoded_entry {
        return form_body_from_schema(entry, schemas, false, warnings, request_name);
    }
    if let Some((_, entry)) = multipart_entry {
        return form_body_from_schema(entry, schemas, true, warnings, request_name);
    }
    if let Some((media_type, entry)) = text_entry {
        let language = if media_type.starts_with("text/html") {
            RawBodyLanguage::Html
        } else if media_type.contains("javascript") {
            RawBodyLanguage::Javascript
        } else if media_type.contains("xml") {
            RawBodyLanguage::Xml
        } else {
            RawBodyLanguage::Text
        };
        let example = synthesize_example_bounded(
            entry.get("schema"),
            schemas,
            warnings,
            request_name,
        );
        let content = match &example {
            Value::String(s) => s.clone(),
            Value::Null => String::new(),
            other => serde_json::to_string(other).unwrap_or_default(),
        };
        return BodySpec::Raw { content, language };
    }

    // Unknown media type: fall back to raw text with a warning.
    if let Some((media_type, entry)) = content.iter().next() {
        let example = synthesize_example_bounded(
            entry.get("schema"),
            schemas,
            warnings,
            request_name,
        );
        push_warning(
            warnings,
            request_name,
            format!("unsupported request media type '{media_type}'; imported as raw text"),
        );
        let content = match &example {
            Value::String(s) => s.clone(),
            Value::Null => String::new(),
            other => serde_json::to_string(other).unwrap_or_default(),
        };
        return BodySpec::Raw {
            content,
            language: RawBodyLanguage::Text,
        };
    }
    BodySpec::None
}

/// Synthesizes urlencoded/multipart rows from an object schema's properties.
fn form_body_from_schema(
    entry: &Value,
    schemas: &BTreeMap<String, Value>,
    multipart: bool,
    warnings: &mut Vec<ImportCompatibilityWarning>,
    request_name: &str,
) -> BodySpec {
    let schema = entry.get("schema");
    let example = synthesize_example_bounded(schema, schemas, warnings, request_name);
    let Value::Object(properties) = example else {
        return BodySpec::None;
    };
    let schema_properties = schema
        .and_then(Value::as_object)
        .and_then(|schema| schema.get("properties"))
        .and_then(Value::as_object);
    let items: Vec<KeyValueRow> = properties
        .iter()
        .map(|(key, value)| {
            let mut row =
                KeyValueRow::new(key.clone(), scalar_to_string(value).unwrap_or_default());
            if multipart {
                let prop_schema = schema_properties.and_then(|props| props.get(key));
                let is_binary = prop_schema
                    .and_then(|s| s.get("format"))
                    .and_then(Value::as_str)
                    .is_some_and(|format| format == "binary")
                    || prop_schema
                        .and_then(|s| s.pointer("/items/format"))
                        .and_then(Value::as_str)
                        .is_some_and(|format| format == "binary");
                row.is_file = is_binary;
                if is_binary {
                    row.value = format!("{key}.bin");
                }
            }
            row
        })
        .collect();
    if multipart {
        BodySpec::MultipartFormData { items }
    } else {
        BodySpec::FormUrlEncoded { items }
    }
}

/// Entry point that enforces both recursion depth and a total node budget.
fn synthesize_example_bounded(
    schema: Option<&Value>,
    schemas: &BTreeMap<String, Value>,
    warnings: &mut Vec<ImportCompatibilityWarning>,
    request_name: &str,
) -> Value {
    let mut remaining_nodes = MAX_EXAMPLE_NODES;
    let mut budget_warned = false;
    synthesize_example(
        schema,
        schemas,
        0,
        &mut remaining_nodes,
        &mut budget_warned,
        warnings,
        request_name,
    )
}

/// Synthesizes an example JSON value from a schema with bounded `$ref` recursion
/// and a total visited-node budget.
fn synthesize_example(
    schema: Option<&Value>,
    schemas: &BTreeMap<String, Value>,
    depth: usize,
    remaining_nodes: &mut usize,
    budget_warned: &mut bool,
    warnings: &mut Vec<ImportCompatibilityWarning>,
    request_name: &str,
) -> Value {
    let Some(schema) = schema else {
        return Value::Null;
    };
    if *remaining_nodes == 0 {
        if !*budget_warned {
            *budget_warned = true;
            push_warning(
                warnings,
                request_name,
                format!(
                    "schema example synthesis exceeded {MAX_EXAMPLE_NODES} nodes; remaining branches were truncated"
                ),
            );
        }
        return Value::Null;
    }
    *remaining_nodes -= 1;
    if depth > MAX_REF_DEPTH {
        push_warning(
            warnings,
            request_name,
            format!(
                "schema recursion exceeded {MAX_REF_DEPTH} levels while synthesizing an example; the branch was cut off"
            ),
        );
        return Value::Null;
    }

    // Inline example > default > const > enum[0].
    for key in ["example", "default", "const"] {
        if let Some(v) = schema.get(key) {
            return v.clone();
        }
    }
    if let Some(enum_values) = schema.get("enum").and_then(Value::as_array)
        && let Some(first) = enum_values.first()
    {
        return first.clone();
    }

    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        return match resolve_ref(schemas, reference) {
            Some(resolved) => synthesize_example(
                Some(resolved),
                schemas,
                depth + 1,
                remaining_nodes,
                budget_warned,
                warnings,
                request_name,
            ),
            None => {
                push_warning(
                    warnings,
                    request_name,
                    format!("unresolvable $ref '{reference}'"),
                );
                Value::Null
            }
        };
    }

    // Composition keywords.
    if let Some(branches) = schema
        .get("oneOf")
        .or_else(|| schema.get("anyOf"))
        .and_then(Value::as_array)
        && let Some(first) = branches.first()
    {
        return synthesize_example(
            Some(first),
            schemas,
            depth + 1,
            remaining_nodes,
            budget_warned,
            warnings,
            request_name,
        );
    }
    if let Some(branches) = schema.get("allOf").and_then(Value::as_array) {
        let mut merged_properties: Vec<(String, Value)> = Vec::new();
        for branch in branches {
            let resolved: Option<&Map<String, Value>> =
                if let Some(properties) = branch.get("properties") {
                    properties.as_object()
                } else if let Some(reference) = branch.get("$ref").and_then(Value::as_str) {
                    resolve_ref(schemas, reference)
                        .and_then(Value::as_object)
                        .and_then(|resolved| resolved.get("properties"))
                        .and_then(Value::as_object)
                } else {
                    None
                };
            if let Some(properties) = resolved {
                for (key, value) in properties {
                    merged_properties.push((key.clone(), value.clone()));
                }
            }
        }
        let mut object = Map::new();
        for (key, prop_schema) in merged_properties {
            object.insert(
                key,
                synthesize_example(
                    Some(&prop_schema),
                    schemas,
                    depth + 1,
                    remaining_nodes,
                    budget_warned,
                    warnings,
                    request_name,
                ),
            );
        }
        return Value::Object(object);
    }

    let schema_type = schema.get("type").and_then(Value::as_str);
    let has_properties = schema.get("properties").is_some();
    let has_items = schema.get("items").is_some();

    // Objects: declared `type: object` or inferred from `properties`.
    if schema_type == Some("object") || (schema_type.is_none() && has_properties) {
        let mut object = Map::new();
        if let Some(props) = schema.get("properties").and_then(Value::as_object) {
            for (key, prop_schema) in props {
                object.insert(
                    key.clone(),
                    synthesize_example(
                        Some(prop_schema),
                        schemas,
                        depth + 1,
                        remaining_nodes,
                        budget_warned,
                        warnings,
                        request_name,
                    ),
                );
            }
        }
        return Value::Object(object);
    }
    // Arrays: declared `type: array` or inferred from `items`.
    if schema_type == Some("array") || (schema_type.is_none() && has_items) {
        let items = synthesize_example(
            schema.get("items"),
            schemas,
            depth + 1,
            remaining_nodes,
            budget_warned,
            warnings,
            request_name,
        );
        return Value::Array(vec![items]);
    }

    match schema_type {
        Some("string") => {
            let format = schema.get("format").and_then(Value::as_str).unwrap_or("");
            Value::String(match format {
                "email" => "user@example.com".into(),
                "date-time" => "2024-01-01T00:00:00Z".into(),
                "date" => "2024-01-01".into(),
                "uuid" => "123e4567-e89b-12d3-a456-426614174000".into(),
                "uri" | "url" | "uri-reference" => "https://example.com".into(),
                "password" => "password123".into(),
                _ => "string".into(),
            })
        }
        Some("integer") => Value::Number(serde_json::Number::from(0)),
        Some("number") => serde_json::json!(0.0),
        Some("boolean") => Value::Bool(false),
        Some("null") | None => Value::Null,
        Some(other) => {
            push_warning(
                warnings,
                request_name,
                format!("unknown schema type '{other}'; the example branch was skipped"),
            );
            Value::Null
        }
    }
}

/// Resolves `#/components/schemas/Name` and `#/definitions/Name` references.
fn resolve_ref<'a>(schemas: &'a BTreeMap<String, Value>, reference: &str) -> Option<&'a Value> {
    let name = reference
        .strip_prefix("#/components/schemas/")
        .or_else(|| reference.strip_prefix("#/definitions/"))?;
    if name.contains('/') {
        return None;
    }
    schemas.get(name)
}

// ---------------------------------------------------------------------------
// Security mapping
// ---------------------------------------------------------------------------

/// Resolves the first scheme of the first security requirement into an [`AuthConfig`].
fn resolve_security_requirement(
    requirement: Option<&Value>,
    doc: &Value,
    owner_name: &str,
    warnings: &mut Vec<ImportCompatibilityWarning>,
) -> Option<AuthConfig> {
    let requirement = requirement?.as_object()?;
    let (scheme_name, _scopes) = requirement.iter().next()?;
    let scheme = doc
        .pointer("/components/securitySchemes")
        .and_then(|schemes| schemes.get(scheme_name))?;

    let scheme_type = scheme.get("type").and_then(Value::as_str).unwrap_or("");
    let config = match scheme_type {
        "http" => match scheme.get("scheme").and_then(Value::as_str).unwrap_or("") {
            "bearer" => {
                push_warning(
                    warnings,
                    owner_name,
                    format!("security scheme '{scheme_name}' (bearer) imported with an empty token; set the token in auth settings"),
                );
                AuthConfig::Bearer {
                    token: String::new(),
                    vault_ref: None,
                }
            }
            "basic" => {
                push_warning(
                    warnings,
                    owner_name,
                    format!("security scheme '{scheme_name}' (basic) imported with empty credentials; fill them in auth settings"),
                );
                AuthConfig::Basic {
                    username: String::new(),
                    password: String::new(),
                    vault_ref: None,
                }
            }
            "digest" => {
                push_warning(
                    warnings,
                    owner_name,
                    format!("security scheme '{scheme_name}' (digest) imported with empty credentials; fill them in auth settings"),
                );
                AuthConfig::Digest {
                    username: String::new(),
                    password: String::new(),
                    algorithm: None,
                    vault_ref: None,
                }
            }
            other => {
                push_warning(
                    warnings,
                    owner_name,
                    format!("unsupported HTTP security scheme '{other}' for '{scheme_name}'; left as inherit"),
                );
                AuthConfig::Inherit
            }
        },
        "apiKey" => {
            let location = match scheme.get("in").and_then(Value::as_str) {
                Some("query") => ApiKeyLocation::Query,
                _ => ApiKeyLocation::Header,
            };
            let key = scheme
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(scheme_name)
                .to_string();
            push_warning(
                warnings,
                owner_name,
                format!("security scheme '{scheme_name}' (apiKey '{key}') imported with an empty value; set the API key in auth settings"),
            );
            AuthConfig::ApiKey {
                key,
                value: String::new(),
                location,
                vault_ref: None,
            }
        }
        "oauth2" | "openIdConnect" => {
            let flows = scheme.get("flows").cloned().unwrap_or(Value::Null);
            let token_url = flows
                .pointer("/clientCredentials/tokenUrl")
                .or_else(|| flows.pointer("/authorizationCode/tokenUrl"))
                .or_else(|| flows.pointer("/password/tokenUrl"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let auth_url = flows
                .pointer("/authorizationCode/authorizationUrl")
                .and_then(Value::as_str)
                .map(String::from);
            push_warning(
                warnings,
                owner_name,
                format!("security scheme '{scheme_name}' (oauth2) imported with empty client credentials; fill them in auth settings"),
            );
            AuthConfig::OAuth2 {
                grant_type: if auth_url.is_some() {
                    OAuth2GrantType::AuthorizationCodePkce
                } else {
                    OAuth2GrantType::ClientCredentials
                },
                auth_url,
                token_url,
                client_id: String::new(),
                client_secret: String::new(),
                scope: None,
                audience: None,
                redirect_port: None,
                client_secret_vault_ref: None,
                access_token_vault_ref: None,
                refresh_token_vault_ref: None,
            }
        }
        other => {
            push_warning(
                warnings,
                owner_name,
                format!("unsupported security scheme type '{other}' for '{scheme_name}'; left as inherit"),
            );
            AuthConfig::Inherit
        }
    };
    Some(config)
}

fn push_warning(
    warnings: &mut Vec<ImportCompatibilityWarning>,
    item_name: &str,
    message: impl Into<String>,
) {
    let warning = ImportCompatibilityWarning {
        item_name: item_name.to_string(),
        message: message.into(),
    };
    if !warnings.contains(&warning) {
        warnings.push(warning);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const PETSTORE_YAML: &str = r##"
openapi: "3.0.3"
info:
  title: Petstore
  version: "1.0.0"
  description: A sample API
servers:
  - url: "https://petstore.example.com/api/{ver}"
    variables:
      ver:
        default: "v1"
security:
  - bearerAuth: []
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
  schemas:
    Pet:
      type: object
      required: [id, name]
      properties:
        id:
          type: integer
        name:
          type: string
        tag:
          type: string
paths:
  /pets/{petId}:
    parameters:
      - name: petId
        in: path
        required: true
        schema:
          type: string
    get:
      tags: [Pets]
      summary: Get a pet
      operationId: getPet
      parameters:
        - name: limit
          in: query
          schema:
            type: integer
            default: 10
      responses:
        "200":
          description: ok
  /pets:
    post:
      tags: [Pets]
      summary: Create pet
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Pet"
      responses:
        "201":
          description: created
  /store/inventory:
    get:
      tags: [Store]
      summary: Inventory
      responses:
        "200":
          description: ok
"##;

    #[test]
    fn parses_openapi_yaml_with_refs_and_tags() {
        let (tree, warnings) = parse_openapi_str(PETSTORE_YAML, None).unwrap();

        assert_eq!(tree.collection.name, "Petstore");
        assert_eq!(tree.collection.description.as_deref(), Some("A sample API"));

        // servers[0].url with the {ver} server variable default substituted.
        let base_url = tree
            .collection
            .variables
            .iter()
            .find(|v| v.key == "baseUrl")
            .expect("baseUrl variable");
        assert_eq!(base_url.value, "https://petstore.example.com/api/v1");

        // Root security requirement maps to a bearer auth on the collection.
        assert!(matches!(
            &tree.collection.auth,
            AuthConfig::Bearer { token, .. } if token.is_empty()
        ));
        assert!(
            warnings
                .iter()
                .any(|w| w.message.contains("bearer")),
            "expected a bearer-token warning: {warnings:?}"
        );

        // Operations are grouped into folders by first tag, in first-appearance order.
        let folder_names: Vec<&str> = tree.folders.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(folder_names, vec!["Pets", "Store"]);
        assert_eq!(tree.requests.len(), 3);

        let get_pet = tree
            .requests
            .iter()
            .find(|r| r.name == "Get a pet")
            .expect("get pet request");
        assert_eq!(get_pet.method, HttpMethod::Get);
        assert_eq!(
            get_pet.url,
            "https://petstore.example.com/api/v1/pets/{{petId}}"
        );
        // The path-level {petId} parameter is represented by the URL template, not a query row.
        assert_eq!(get_pet.params.len(), 1);
        assert_eq!(get_pet.params[0].key, "limit");
        assert_eq!(get_pet.params[0].value, "10");
        let pets_folder = &tree.folders.iter().find(|f| f.name == "Pets").unwrap().id;
        assert_eq!(get_pet.folder_id.as_deref(), Some(pets_folder.as_str()));

        let create_pet = tree
            .requests
            .iter()
            .find(|r| r.name == "Create pet")
            .expect("create pet request");
        assert_eq!(create_pet.method, HttpMethod::Post);
        match &create_pet.body {
            BodySpec::Raw { content, language } => {
                assert_eq!(*language, RawBodyLanguage::Json);
                // Synthesized from the $ref'd Pet schema.
                assert!(content.contains("\"name\""), "body: {content}");
                assert!(content.contains("\"id\""), "body: {content}");
            }
            other => panic!("expected raw JSON body, got {other:?}"),
        }
    }

    #[test]
    fn respects_collection_name_override() {
        let (tree, _) = parse_openapi_str(PETSTORE_YAML, Some("My Pets")).unwrap();
        assert_eq!(tree.collection.name, "My Pets");
    }

    #[test]
    fn parses_json_documents_too() {
        let json = r#"{
            "openapi": "3.1.0",
            "info": { "title": "Mini", "version": "0.1" },
            "paths": {
                "/ping": {
                    "get": {
                        "responses": { "200": { "description": "ok" } }
                    }
                }
            }
        }"#;
        let (tree, warnings) = parse_openapi_str(json, None).unwrap();
        assert_eq!(tree.collection.name, "Mini");
        assert_eq!(tree.requests.len(), 1);
        assert_eq!(tree.requests[0].url, "{{baseUrl}}/ping");
        assert!(
            warnings.iter().any(|w| w.message.contains("{{baseUrl}}")),
            "expected a baseUrl warning: {warnings:?}"
        );
    }

    #[test]
    fn ref_recursion_is_bounded() {
        let yaml = r##"
openapi: "3.0.3"
info:
  title: Loop
  version: "0.1"
paths:
  /loop:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/A"
      responses:
        "200":
          description: ok
components:
  schemas:
    A:
      type: object
      properties:
        b:
          $ref: "#/components/schemas/B"
    B:
      type: object
      properties:
        a:
          $ref: "#/components/schemas/A"
"##;
        let (tree, warnings) = parse_openapi_str(yaml, None).unwrap();
        let BodySpec::Raw { content, .. } = &tree.requests[0].body else {
            panic!("expected a synthesized body");
        };
        assert!(content.contains("\"b\""), "body: {content}");
        assert!(
            warnings.iter().any(|w| w.message.contains("recursion")),
            "expected a recursion warning: {warnings:?}"
        );
    }

    #[test]
    fn rejects_swagger_2_and_unknown_versions() {
        let swagger = r#"{"swagger": "2.0", "info": {"title": "Old", "version": "1"}}"#;
        let err = parse_openapi_str(swagger, None).unwrap_err();
        assert!(err.to_string().contains("OpenAPI 2.0"), "{err}");

        let v4 = r#"{"openapi": "4.0.0", "info": {"title": "X", "version": "1"}}"#;
        let err = parse_openapi_str(v4, None).unwrap_err();
        assert!(
            err.to_string().contains("unsupported OpenAPI version"),
            "{err}"
        );
    }

    #[test]
    fn invalid_input_fails_with_import_error() {
        let err = parse_openapi_str("::: definitely neither json nor yaml: [", None).unwrap_err();
        assert!(matches!(err, ApiError::Import(_)), "{err:?}");
    }

    #[test]
    fn api_key_and_oauth_schemes_map() {
        let yaml = r#"
openapi: "3.0.3"
info:
  title: Sec
  version: "0.1"
security:
  - keyAuth: []
components:
  securitySchemes:
    keyAuth:
      type: apiKey
      in: header
      name: X-Api-Key
    oauthFlow:
      type: oauth2
      flows:
        clientCredentials:
          tokenUrl: "https://auth.example.com/oauth/token"
paths:
  /token:
    get:
      security:
        - oauthFlow: []
      responses:
        "200":
          description: ok
"#;
        let (tree, warnings) = parse_openapi_str(yaml, None).unwrap();
        assert!(matches!(
            &tree.collection.auth,
            AuthConfig::ApiKey { key, location, .. }
                if key == "X-Api-Key" && *location == ApiKeyLocation::Header
        ));
        let request = &tree.requests[0];
        match &request.auth {
            AuthConfig::OAuth2 {
                token_url,
                grant_type,
                ..
            } => {
                assert_eq!(token_url, "https://auth.example.com/oauth/token");
                assert_eq!(*grant_type, OAuth2GrantType::ClientCredentials);
            }
            other => panic!("expected oauth2 auth, got {other:?}"),
        }
        assert!(
            warnings.iter().any(|w| w.message.contains("empty value")),
            "expected an apiKey warning: {warnings:?}"
        );
    }

    #[test]
    fn synthesize_example_stops_at_node_budget() {
        let mut props = Map::new();
        for i in 0..80 {
            let mut inner = Map::new();
            for j in 0..80 {
                inner.insert(format!("k{j}"), serde_json::json!({ "type": "string" }));
            }
            props.insert(
                format!("obj{i}"),
                serde_json::json!({ "type": "object", "properties": inner }),
            );
        }
        let schema = serde_json::json!({ "type": "object", "properties": props });
        let schemas = BTreeMap::new();
        let mut warnings = Vec::new();
        let value = synthesize_example_bounded(Some(&schema), &schemas, &mut warnings, "POST /big");
        assert!(value.is_object());
        assert_eq!(
            warnings
                .iter()
                .filter(|w| w.message.contains("exceeded"))
                .count(),
            1,
            "expected exactly one node-budget warning: {warnings:?}"
        );
    }
}
