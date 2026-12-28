//! `.env` (dotenv) file importer for `qdx` environments.
//!
//! Security & bounds:
//! - Hard byte cap (`MAX_DOTENV_BYTES = 1 MiB`) and variable cap (`MAX_DOTENV_VARS = 2_000`).
//! - Rejects symlinks (`fs::symlink_metadata`) and non-regular files.
//! - Routes secret-looking keys (via [`is_likely_secret_key`]) and values containing
//!   embedded URI credentials (`scheme://user:pass@host`) straight into `VaultSecretStore`
//!   under canonical `api:env:<id>:<key>` references.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use qdx_core::{EnvironmentTag, SecretString};
use uuid::Uuid;

use super::{ImportBundle, build_preview};
use crate::error::{ApiError, Result};
use crate::model::{
    EnvVariable, Environment, ImportCompatibilityWarning, ImportPreview, is_likely_secret_key,
    vault_key_env_var,
};

/// Maximum dotenv file/input size accepted (1 MiB).
pub const MAX_DOTENV_BYTES: usize = 1024 * 1024;

/// Maximum number of variables parsed from a single dotenv file.
pub const MAX_DOTENV_VARS: usize = 2_000;

/// Returns `true` when `path`'s filename looks like a `.env` file
/// (`.env`, `.env.<suffix>`, or `<name>.env`).
#[must_use]
pub fn is_dotenv_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower == ".env" || lower.starts_with(".env.") || lower.ends_with(".env")
}

/// Parses a dotenv file at `path` into an [`ImportBundle`] containing one [`Environment`].
///
/// Rejects symlinks, non-files, and files larger than [`MAX_DOTENV_BYTES`].
pub fn parse_dotenv_path(path: &Path, env_name: Option<&str>) -> Result<ImportBundle> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        ApiError::Import(format!("cannot inspect dotenv file '{}': {err}", path.display()))
    })?;
    if meta.file_type().is_symlink() {
        return Err(ApiError::Import(format!(
            "refusing to follow symlink dotenv file '{}'",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(ApiError::Import(format!(
            "dotenv path '{}' is not a regular file",
            path.display()
        )));
    }

    let file = File::open(path).map_err(|err| {
        ApiError::Import(format!("cannot open dotenv file '{}': {err}", path.display()))
    })?;
    let mut bytes = Vec::new();
    file.take((MAX_DOTENV_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| {
            ApiError::Import(format!("failed reading dotenv file '{}': {err}", path.display()))
        })?;
    if bytes.len() > MAX_DOTENV_BYTES {
        return Err(ApiError::Import(format!(
            "dotenv file '{}' exceeds the {MAX_DOTENV_BYTES} byte limit",
            path.display()
        )));
    }
    let content = String::from_utf8(bytes).map_err(|err| {
        ApiError::Import(format!("dotenv file '{}' is not valid UTF-8: {err}", path.display()))
    })?;

    let inferred_name = env_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| infer_dotenv_env_name(path));
    let (env, secrets, warnings) = parse_dotenv_str(&content, Some(&inferred_name))?;

    let mut bundle = ImportBundle {
        collections: Vec::new(),
        environments: vec![env],
        globals: None,
        preview: ImportPreview {
            compatibility_warnings: warnings,
            ..ImportPreview::default()
        },
        extracted_secrets: secrets,
    };
    bundle.preview = build_preview(&path.display().to_string(), &bundle, &[], &[]);
    Ok(bundle)
}

/// Parses inline dotenv text into an [`Environment`], extracted Vault secrets, and warnings.
pub fn parse_dotenv_str(
    content: &str,
    env_name: Option<&str>,
) -> Result<(
    Environment,
    Vec<(String, SecretString)>,
    Vec<ImportCompatibilityWarning>,
)> {
    if content.len() > MAX_DOTENV_BYTES {
        return Err(ApiError::Import(format!(
            "dotenv input exceeds the {MAX_DOTENV_BYTES} byte limit"
        )));
    }

    let name = env_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Imported .env")
        .to_string();
    let env_id = Uuid::new_v4().to_string();
    let env_tag = infer_environment_tag(&name);

    let mut warnings = Vec::new();
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut key_positions: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();

    let chars: Vec<char> = content.chars().collect();
    let mut pos = 0usize;
    let mut line_no = 1usize;

    while pos < chars.len() {
        // Skip leading horizontal whitespace and blank lines.
        while pos < chars.len() && (chars[pos] == ' ' || chars[pos] == '\t' || chars[pos] == '\r') {
            pos += 1;
        }
        if pos >= chars.len() {
            break;
        }
        if chars[pos] == '\n' {
            pos += 1;
            line_no += 1;
            continue;
        }
        // Skip full-line comments.
        if chars[pos] == '#' {
            while pos < chars.len() && chars[pos] != '\n' {
                pos += 1;
            }
            if pos < chars.len() {
                pos += 1;
                line_no += 1;
            }
            continue;
        }

        // Read key up to `=` or newline.
        let key_start = pos;
        let mut eq_pos = None;
        while pos < chars.len() && chars[pos] != '\n' {
            if chars[pos] == '=' {
                eq_pos = Some(pos);
                break;
            }
            pos += 1;
        }

        let Some(eq_idx) = eq_pos else {
            warnings.push(ImportCompatibilityWarning {
                item_name: format!("line {line_no}"),
                message: "skipped line without '=' separator".into(),
            });
            if pos < chars.len() && chars[pos] == '\n' {
                pos += 1;
                line_no += 1;
            }
            continue;
        };

        let mut raw_key: String = chars[key_start..eq_idx].iter().collect();
        raw_key = raw_key.trim().to_string();
        if let Some(rest) = raw_key.strip_prefix("export")
            && rest.starts_with(|c: char| c == ' ' || c == '\t')
        {
            raw_key = rest.trim().to_string();
        }
        if !is_valid_env_key(&raw_key) {
            warnings.push(ImportCompatibilityWarning {
                item_name: format!("line {line_no}"),
                message: format!("skipped invalid variable name '{raw_key}'"),
            });
            // Skip to end of line.
            pos = eq_idx + 1;
            while pos < chars.len() && chars[pos] != '\n' {
                pos += 1;
            }
            if pos < chars.len() {
                pos += 1;
                line_no += 1;
            }
            continue;
        }

        pos = eq_idx + 1;
        let value = match chars.get(pos).copied() {
            Some('"') => {
                pos += 1;
                let mut val = String::new();
                let mut closed = false;
                while pos < chars.len() {
                    let ch = chars[pos];
                    pos += 1;
                    if ch == '\n' {
                        line_no += 1;
                    }
                    if ch == '\\' && pos < chars.len() {
                        let esc = chars[pos];
                        pos += 1;
                        match esc {
                            'n' => val.push('\n'),
                            'r' => val.push('\r'),
                            't' => val.push('\t'),
                            '"' => val.push('"'),
                            '\\' => val.push('\\'),
                            other => {
                                val.push('\\');
                                val.push(other);
                            }
                        }
                    } else if ch == '"' {
                        closed = true;
                        break;
                    } else {
                        val.push(ch);
                    }
                }
                if !closed {
                    warnings.push(ImportCompatibilityWarning {
                        item_name: raw_key.clone(),
                        message: "unterminated double-quoted value".into(),
                    });
                }
                while pos < chars.len() && chars[pos] != '\n' {
                    pos += 1;
                }
                if pos < chars.len() {
                    pos += 1;
                    line_no += 1;
                }
                val
            }
            Some('\'') => {
                pos += 1;
                let mut val = String::new();
                let mut closed = false;
                while pos < chars.len() {
                    let ch = chars[pos];
                    pos += 1;
                    if ch == '\n' {
                        line_no += 1;
                    }
                    if ch == '\'' {
                        closed = true;
                        break;
                    }
                    val.push(ch);
                }
                if !closed {
                    warnings.push(ImportCompatibilityWarning {
                        item_name: raw_key.clone(),
                        message: "unterminated single-quoted value".into(),
                    });
                }
                while pos < chars.len() && chars[pos] != '\n' {
                    pos += 1;
                }
                if pos < chars.len() {
                    pos += 1;
                    line_no += 1;
                }
                val
            }
            _ => {
                let mut val = String::new();
                while pos < chars.len() && chars[pos] != '\n' {
                    let ch = chars[pos];
                    if ch == '#'
                        && val.ends_with(|c: char| c == ' ' || c == '\t')
                    {
                        while pos < chars.len() && chars[pos] != '\n' {
                            pos += 1;
                        }
                        break;
                    }
                    val.push(ch);
                    pos += 1;
                }
                if pos < chars.len() && chars[pos] == '\n' {
                    pos += 1;
                    line_no += 1;
                }
                val.trim_end_matches([' ', '\t', '\r']).to_string()
            }
        };

        if let Some(&existing_idx) = key_positions.get(&raw_key) {
            entries[existing_idx].1 = value;
        } else {
            if entries.len() >= MAX_DOTENV_VARS {
                warnings.push(ImportCompatibilityWarning {
                    item_name: raw_key,
                    message: format!("exceeded {MAX_DOTENV_VARS} variable limit; remaining lines skipped"),
                });
                break;
            }
            key_positions.insert(raw_key.clone(), entries.len());
            entries.push((raw_key, value));
        }
    }

    let mut secrets = Vec::new();
    let mut variables = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        let is_secret = is_likely_secret_key(&key) || has_embedded_uri_credentials(&value);
        if is_secret && !value.is_empty() {
            let vault_key = vault_key_env_var(&env_id, &key);
            secrets.push((vault_key.clone(), SecretString::new(value)));
            variables.push(EnvVariable {
                key,
                value: String::new(),
                initial_value: None,
                enabled: true,
                secret: true,
                vault_ref: Some(vault_key),
                description: None,
            });
        } else {
            variables.push(EnvVariable {
                key,
                value,
                initial_value: None,
                enabled: true,
                secret: is_secret,
                vault_ref: None,
                description: None,
            });
        }
    }

    let env = Environment {
        id: env_id,
        name,
        env_tag,
        is_globals: false,
        variables,
        updated_at: chrono::Utc::now(),
    };
    Ok((env, secrets, warnings))
}

fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
}

/// Detects `scheme://user:pass@host` embedded credentials before the first path `/`.
fn has_embedded_uri_credentials(value: &str) -> bool {
    let Some((_, rest)) = value.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if let Some((userinfo, _)) = authority.split_once('@') {
        userinfo.contains(':')
    } else {
        false
    }
}

fn infer_dotenv_env_name(path: &Path) -> String {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(".env");
    let lower = file_name.to_ascii_lowercase();
    if let Some(suffix) = lower.strip_prefix(".env.") {
        return match suffix {
            "prod" | "production" => "Production".into(),
            "stag" | "stg" | "staging" => "Staging".into(),
            "dev" | "development" => "Development".into(),
            "local" => "Local".into(),
            other => other.to_string(),
        };
    }
    if lower == ".env" {
        return path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| "Imported .env".into());
    }
    if let Some(stem) = file_name.strip_suffix(".env").or_else(|| file_name.strip_suffix(".ENV")) {
        if !stem.is_empty() {
            return stem.to_string();
        }
    }
    "Imported .env".into()
}

fn infer_environment_tag(name: &str) -> EnvironmentTag {
    let lower = name.to_ascii_lowercase();
    if lower.contains("prod") {
        EnvironmentTag::Prod
    } else if lower.contains("stag") || lower.contains("stg") {
        EnvironmentTag::Staging
    } else if lower.contains("dev") {
        EnvironmentTag::Development
    } else {
        EnvironmentTag::Local
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn parses_dotenv_quotes_escapes_multiline_comments_exports_and_duplicates() {
        let input = r#"
# Top comment
BASE_URL=https://api.example.com # inline comment
export API_VERSION="2026-12-01"
SINGLE='literal # not a comment'
MULTI="line1\nline2"
MULTILINE_RAW='first
second'
BASE_URL=https://override.example.com
API_KEY=sk-live-secret-123
DATABASE_URL=postgres://alice:hunter2@db.example.com:5432/app
BAD LINE WITHOUT EQUALS
"#;
        let (env, secrets, warnings) = parse_dotenv_str(input, Some("Production")).unwrap();
        assert_eq!(env.name, "Production");
        assert_eq!(env.env_tag, EnvironmentTag::Prod);
        assert_eq!(warnings.len(), 1);

        let get = |k: &str| env.variables.iter().find(|v| v.key == k).unwrap();
        assert_eq!(get("BASE_URL").value, "https://override.example.com");
        assert_eq!(get("API_VERSION").value, "2026-12-01");
        assert_eq!(get("SINGLE").value, "literal # not a comment");
        assert_eq!(get("MULTI").value, "line1\nline2");
        assert_eq!(get("MULTILINE_RAW").value, "first\nsecond");

        assert!(get("API_KEY").secret);
        assert!(get("API_KEY").value.is_empty());
        assert!(get("API_KEY").vault_ref.is_some());
        assert!(get("DATABASE_URL").secret);
        assert!(get("DATABASE_URL").value.is_empty());
        assert_eq!(secrets.len(), 2);
        let serialized = serde_json::to_string(&env).unwrap();
        assert!(!serialized.contains("sk-live-secret-123"));
        assert!(!serialized.contains("hunter2"));
    }

    #[test]
    fn dotenv_path_infers_name_and_rejects_symlinks_and_oversized_inputs() {
        let dir = TempDir::new().unwrap();
        let prod_path = dir.path().join(".env.production");
        fs::write(&prod_path, "HOST=example.com\nTOKEN=tok-1\n").unwrap();
        assert!(is_dotenv_path(&prod_path));
        assert!(is_dotenv_path(Path::new("app.env")));
        assert!(!is_dotenv_path(Path::new("collection.json")));

        let bundle = parse_dotenv_path(&prod_path, None).unwrap();
        assert_eq!(bundle.environments.len(), 1);
        assert_eq!(bundle.environments[0].name, "Production");
        assert_eq!(bundle.environments[0].env_tag, EnvironmentTag::Prod);
        assert_eq!(bundle.extracted_secrets.len(), 1);

        #[cfg(unix)]
        {
            let link = dir.path().join(".env.link");
            std::os::unix::fs::symlink(&prod_path, &link).unwrap();
            assert!(parse_dotenv_path(&link, None).is_err());
        }

        let big = "A=".to_string() + &"x".repeat(MAX_DOTENV_BYTES + 1);
        assert!(parse_dotenv_str(&big, None).is_err());
    }
}
