use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use aes::Aes128;
use aes::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{QdxError, Result};
use crate::profile::{
    AddProfileRequest, DriverKind, EnvironmentTag, ProfileStore, TlsMode, build_uri_from_fields,
    validate_profile_name,
};
use crate::secret::{SecretString, sanitize_uri};

/// DBeaver Community's `LOCAL_KEY_CACHE` AES-128-CBC key for `credentials-config.json`
/// (`[-70, -69, 74, -97, 119, 74, -72, 83, -55, 108, 45, 101, 61, -2, 84, 74]`,
/// only valid when no custom master password is configured).
const DBEAVER_COMMUNITY_KEY: [u8; 16] = [
    0xba, 0xbb, 0x4a, 0x9f, 0x77, 0x4a, 0xb8, 0x53, 0xc9, 0x6c, 0x2d, 0x65, 0x3d, 0xfe, 0x54, 0x4a,
];

struct DbeaverCredential {
    username: Option<String>,
    password: Option<SecretString>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbeaverConnectionCandidate {
    pub id: String,
    pub name: String,
    pub suggested_profile_name: String,
    pub raw_driver: String,
    pub catalog_id: &'static str,
    pub driver_kind: Option<DriverKind>,
    pub env: EnvironmentTag,
    pub host: String,
    pub port: Option<u16>,
    pub database: Option<String>,
    pub username: Option<String>,
    pub uri_template: Option<String>,
    pub has_saved_password: bool,
    pub show_all_databases: bool,
    pub tls_mode: TlsMode,
    /// `false` when data-sources.json carried no SSL setting and `tls_mode` is the fail-closed
    /// default for `env` (reported as a warning when the connection is imported).
    pub tls_mode_explicit: bool,
    pub selected: bool,
}

#[derive(Debug, Clone)]
pub struct DbeaverDiscoveryResult {
    pub workspace_dir: PathBuf,
    pub candidates: Vec<DbeaverConnectionCandidate>,
    pub credentials_readable: bool,
    pub credentials_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbeaverImportReport {
    pub imported: Vec<String>,
    pub skipped: Vec<(String, String)>,
    pub warnings: Vec<String>,
}

/// Candidate standard locations for a local DBeaver workspace `.dbeaver` folder.
#[must_use]
pub fn default_dbeaver_workspace_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(home) = dirs::home_dir() {
        // macOS standard DBeaver workspace
        paths.push(home.join("Library/DBeaverData/workspace6/General/.dbeaver"));
        paths.push(home.join("Library/DBeaverData/workspace6/.metadata"));
    }
    if let Some(data) = dirs::data_local_dir() {
        // Linux & Windows DBeaver workspace
        paths.push(data.join("DBeaverData/workspace6/General/.dbeaver"));
    }
    if let Some(data) = dirs::data_dir() {
        paths.push(data.join("DBeaverData/workspace6/General/.dbeaver"));
    }
    paths
}

fn resolve_workspace_dir(path_override: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = path_override {
        if p.is_file()
            && let Some(parent) = p.parent()
        {
            return Ok(parent.to_path_buf());
        }
        return Ok(p.to_path_buf());
    }

    for candidate in default_dbeaver_workspace_paths() {
        if candidate.join("data-sources.json").exists() {
            return Ok(candidate);
        }
    }

    Err(QdxError::Config(
        "no local DBeaver workspace found; pass `--path <dir-containing-data-sources.json>`".into(),
    ))
}

/// Scans `data-sources.json` (and probes `credentials-config.json` strictly in memory without
/// storing or logging any secrets) and returns selectable candidates.
pub fn discover_dbeaver_workspace(path_override: Option<&Path>) -> Result<DbeaverDiscoveryResult> {
    let workspace_dir = resolve_workspace_dir(path_override)?;
    let data_sources_path = workspace_dir.join("data-sources.json");
    if !data_sources_path.exists() {
        return Err(QdxError::Config(format!(
            "DBeaver data-sources.json not found in '{}'",
            workspace_dir.display()
        )));
    }

    let raw_json = fs::read_to_string(&data_sources_path)?;
    let root: Value = serde_json::from_str(&raw_json)
        .map_err(|err| QdxError::Config(format!("invalid DBeaver data-sources.json: {err}")))?;

    let probe = probe_credentials_metadata(&workspace_dir);
    let creds_map = probe.creds;
    let credentials_readable = probe.readable;
    let credentials_note = probe.note;

    let connections = root
        .get("connections")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            QdxError::Config("DBeaver data-sources.json missing 'connections' object".into())
        })?;

    let mut candidates = Vec::new();
    for (conn_id, entry) in connections {
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(conn_id.as_str())
            .to_string();
        let raw_driver = entry
            .get("driver")
            .and_then(Value::as_str)
            .or_else(|| entry.get("provider").and_then(Value::as_str))
            .unwrap_or("unknown")
            .to_string();
        let provider = entry.get("provider").and_then(Value::as_str).unwrap_or("");
        let (catalog_id, driver_kind) = map_dbeaver_driver(provider, &raw_driver);

        let cfg = entry.get("configuration").unwrap_or(&Value::Null);
        let conn_type = cfg
            .get("type")
            .and_then(Value::as_str)
            .or_else(|| entry.get("type").and_then(Value::as_str))
            .unwrap_or("");

        let url_str = cfg.get("url").and_then(Value::as_str);

        let mut host = cfg
            .get("host")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let mut port = cfg.get("port").and_then(|v| {
            v.as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .or_else(|| v.as_str().and_then(|s| s.parse::<u16>().ok()))
        });
        let mut database = cfg
            .get("database")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        if host.is_empty()
            && let Some(u) = url_str
            && let Some((h, p, db)) = parse_host_port_db_from_dbeaver_url(u)
        {
            host = h;
            if port.is_none() {
                port = p;
            }
            if database.is_none() {
                database = db;
            }
        }
        if host.is_empty() {
            host = "localhost".to_string();
        }
        let env = detect_environment(conn_type, &name, &host);

        let cred_meta = creds_map.get(conn_id.as_str());
        let username = cfg
            .get("user")
            .and_then(Value::as_str)
            .or_else(|| cfg.get("username").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| cred_meta.and_then(|(u, _)| u.clone()));

        let has_saved_password = cred_meta.is_some_and(|(_, has_pw)| *has_pw);
        let show_all_databases = cfg
            .get("provider-properties")
            .and_then(|p| p.get("@dbeaver-show-non-default-db@"))
            .and_then(|v| {
                v.as_bool()
                    .or_else(|| v.as_str().map(|s| s.eq_ignore_ascii_case("true")))
            })
            .unwrap_or(false);
        // A SQLite or DuckDB file is named by the path in its JDBC URL
        // (`jdbc:sqlite:/app/db.sqlite3`, `jdbc:duckdb:/app/db.duckdb`), which no reading of
        // host, port or database would find.
        let jdbc_file_prefix = match driver_kind {
            Some(DriverKind::Sqlite) => Some("jdbc:sqlite:"),
            Some(DriverKind::DuckDb) => Some("jdbc:duckdb:"),
            _ => None,
        };
        if let Some(file) = jdbc_file_prefix
            .and_then(|prefix| url_str.and_then(|url| url.strip_prefix(prefix)))
            .map(str::trim)
        {
            match driver_kind {
                // A DuckDB URL with nothing after the colon, or `jdbc:duckdb:memory`, names
                // the in-memory database: never a host, and never a file called `memory`.
                Some(DriverKind::DuckDb)
                    if file.is_empty() || file.eq_ignore_ascii_case("memory") =>
                {
                    database = Some(":memory:".to_string());
                }
                _ if !file.is_empty() => database = Some(file.to_string()),
                _ => {}
            }
        }
        let suggested_profile_name = slugify_profile_name(&name, conn_id);
        let (tls_mode, tls_mode_explicit) = if driver_kind.is_some_and(|kind| kind.is_file_based())
        {
            // A file on disk has no transport to encrypt, so there is no TLS setting to look for.
            (TlsMode::Disable, true)
        } else {
            detect_dbeaver_tls_mode(cfg, env)
        };

        let uri_template = if let Some(kind) = driver_kind {
            if port.is_none() {
                port = Some(kind.default_port());
            }
            build_uri_from_fields(
                kind,
                &host,
                port,
                database.as_deref(),
                username.as_deref(),
                None,
                tls_mode,
            )
            .ok()
            .map(|s| sanitize_uri(s.expose()))
        } else {
            None
        };

        candidates.push(DbeaverConnectionCandidate {
            id: conn_id.clone(),
            name,
            suggested_profile_name,
            raw_driver,
            catalog_id,
            driver_kind,
            env,
            host,
            port,
            database,
            username,
            uri_template,
            has_saved_password,
            show_all_databases,
            tls_mode,
            tls_mode_explicit,
            selected: driver_kind.is_some(),
        });
    }

    candidates.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(DbeaverDiscoveryResult {
        workspace_dir,
        candidates,
        credentials_readable,
        credentials_note,
    })
}

/// Imports selected candidates from a scanned DBeaver workspace into `ProfileStore`.
/// Decrypted passwords remain strictly in zeroized memory and are written directly to the OS keychain.
pub fn import_dbeaver_candidates(
    store: &ProfileStore,
    discovery: &DbeaverDiscoveryResult,
    selected_ids: &[String],
    import_passwords: bool,
    replace: bool,
) -> Result<DbeaverImportReport> {
    let mut credentials: HashMap<String, DbeaverCredential> =
        decrypt_dbeaver_credentials_in_memory(&discovery.workspace_dir).unwrap_or_default();

    let mut report = DbeaverImportReport {
        imported: Vec::new(),
        skipped: Vec::new(),
        warnings: Vec::new(),
    };

    if import_passwords
        && !discovery.credentials_readable
        && let Some(note) = &discovery.credentials_note
    {
        report.warnings.push(note.clone());
    }

    for candidate in &discovery.candidates {
        if !selected_ids.contains(&candidate.id) {
            continue;
        }
        let Some(driver) = candidate.driver_kind else {
            report.skipped.push((
                candidate.name.clone(),
                format!("driver '{}' is coming soon", candidate.raw_driver),
            ));
            continue;
        };

        let profile_name = if validate_profile_name(&candidate.suggested_profile_name).is_ok() {
            candidate.suggested_profile_name.clone()
        } else {
            format!("dbeaver-{}", candidate.id.to_ascii_lowercase())
        };

        let mut cred = credentials.remove(&candidate.id);
        let password = if import_passwords {
            cred.as_mut().and_then(|c| c.password.take())
        } else {
            None
        };
        let username = candidate
            .username
            .as_deref()
            .or_else(|| cred.as_ref().and_then(|c| c.username.as_deref()));

        let tls_mode = candidate.tls_mode;

        let secret_uri = build_uri_from_fields(
            driver,
            &candidate.host,
            candidate.port,
            candidate.database.as_deref(),
            username,
            password.as_ref().map(SecretString::expose),
            tls_mode,
        )?;

        match store.add_profile(AddProfileRequest {
            name: profile_name.clone(),
            driver,
            uri: secret_uri,
            env: candidate.env,
            readonly: None,
            show_all_databases: candidate.show_all_databases,
            tls_mode: Some(tls_mode),
            replace,
        }) {
            Ok(_) => {
                if !candidate.tls_mode_explicit {
                    report.warnings.push(format!(
                        "{profile_name}: no TLS setting found in DBeaver; imported with tls_mode '{}' (edit the profile if this server does not support TLS)",
                        tls_mode
                    ));
                }
                report.imported.push(profile_name);
            }
            Err(err) => report.skipped.push((profile_name, err.to_string())),
        }
    }

    // Drop remaining decrypted credentials immediately (each SecretString zeroizes on drop)
    credentials.clear();
    Ok(report)
}

fn map_dbeaver_driver(provider: &str, driver: &str) -> (&'static str, Option<DriverKind>) {
    let p = provider.to_ascii_lowercase();
    let d = driver.to_ascii_lowercase();
    if p.contains("postgres") || d.contains("postgres") || d.contains("redshift") {
        ("postgres", Some(DriverKind::Postgres))
    } else if p.contains("mongo") || d.contains("mongo") {
        ("mongo", Some(DriverKind::Mongo))
    } else if p.contains("sqlite") || d.contains("sqlite") {
        ("sqlite", Some(DriverKind::Sqlite))
    } else if p.contains("mariadb") || d.contains("mariadb") {
        ("mariadb", Some(DriverKind::MariaDb))
    } else if p.contains("mysql") || d.contains("mysql") {
        ("mysql", Some(DriverKind::Mysql))
    } else if p.contains("redis") || d.contains("redis") {
        ("redis", Some(DriverKind::Redis))
    } else if p.contains("clickhouse") || d.contains("clickhouse") {
        ("clickhouse", Some(DriverKind::ClickHouse))
    } else if p.contains("duckdb") || d.contains("duckdb") {
        ("duckdb", Some(DriverKind::DuckDb))
    } else {
        ("sqlite", None)
    }
}

/// Property names a DBeaver driver configuration or SSL handler carries a TLS mode in.
const TLS_MODE_PROP_KEYS: [&str; 3] = ["sslmode", "ssl.mode", "sslMode"];

/// Maps a TLS mode as spelled by PostgreSQL (`sslmode`: `disable`, `allow`, `prefer`, `require`,
/// `verify-ca`, `verify-full`) or by MySQL Connector/J (`sslMode`: `DISABLED`, `PREFERRED`,
/// `REQUIRED`, `VERIFY_CA`, `VERIFY_IDENTITY`) onto a [`TlsMode`], in any letter case. Returns
/// `None` for every other value.
fn parse_ssl_mode_str(raw: &str) -> Option<TlsMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "disable" | "disabled" => Some(TlsMode::Disable),
        "prefer" | "preferred" | "allow" => Some(TlsMode::Prefer),
        "require" | "required" => Some(TlsMode::Require),
        // qdx has no CA-only level: never downgrade a verifying mode to the unauthenticated
        // `Require`, always take the stricter `VerifyFull`.
        "verify-ca" | "verify_ca" | "verify-full" | "verify_full" | "verify-identity"
        | "verify_identity" => Some(TlsMode::VerifyFull),
        _ => None,
    }
}

/// TLS mode explicitly configured on a DBeaver connection, or `None` when data-sources.json
/// carries no SSL setting for it.
///
/// An enabled SSL handler that names a TLS mode qdx cannot read is reported as `VerifyFull`.
/// Dropping such a mode to the unauthenticated `Require` would silently take the verification
/// the handler asked for away from the connection; the strict mode instead makes a server that
/// cannot satisfy it fail loudly.
///
/// TLS that is only switched on names no level of verification either, so it fails closed the
/// same way: an enabled handler without a mode key and a bare `ssl` property are both reported
/// as `VerifyFull`. `Require` is reported only when a mode string names it.
fn explicit_dbeaver_tls_mode(cfg: &Value) -> Option<TlsMode> {
    if let Some(handlers) = cfg.get("handlers").and_then(Value::as_object) {
        for key in [
            "ssl",
            "postgre_ssl",
            "postgres_ssl",
            "mysql_ssl",
            "mongo_ssl",
        ] {
            if let Some(handler) = handlers.get(key)
                && handler.get("enabled").and_then(Value::as_bool) == Some(true)
            {
                let props = handler.get("properties").and_then(Value::as_object);
                for prop_key in TLS_MODE_PROP_KEYS {
                    let Some(value) = props.and_then(|props| props.get(prop_key)) else {
                        continue;
                    };
                    return Some(
                        value
                            .as_str()
                            .and_then(parse_ssl_mode_str)
                            .unwrap_or(TlsMode::VerifyFull),
                    );
                }
                // Switched on without naming a mode: the strict mode, never the unauthenticated
                // `Require`, which would encrypt the connection while verifying nobody.
                return Some(TlsMode::VerifyFull);
            }
        }
    }

    if let Some(props) = cfg.get("properties").and_then(Value::as_object) {
        for prop_key in TLS_MODE_PROP_KEYS {
            if let Some(mode) = props
                .get(prop_key)
                .and_then(Value::as_str)
                .and_then(parse_ssl_mode_str)
            {
                return Some(mode);
            }
        }
        if let Some(ssl) = props.get("ssl") {
            if ssl.as_bool() == Some(true)
                || ssl.as_str().is_some_and(|s| s.eq_ignore_ascii_case("true"))
            {
                // Only switched on, with no mode key naming a level: fail closed like an
                // enabled handler that names none.
                return Some(TlsMode::VerifyFull);
            }
            if ssl.as_bool() == Some(false)
                || ssl
                    .as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("false"))
            {
                return Some(TlsMode::Disable);
            }
        }
    }

    None
}

/// TLS mode an imported DBeaver connection is saved with, plus whether DBeaver configured it
/// explicitly. A connection without any SSL setting takes the fail-closed default for `env`
/// (`VerifyFull` for prod, `Require` otherwise) instead of the opportunistic `Prefer`, which
/// is only imported when DBeaver explicitly says so.
fn detect_dbeaver_tls_mode(cfg: &Value, env: EnvironmentTag) -> (TlsMode, bool) {
    let explicit = explicit_dbeaver_tls_mode(cfg);
    let is_explicit = explicit.is_some();
    (
        explicit.unwrap_or_else(|| TlsMode::default_for_env(env)),
        is_explicit,
    )
}

fn detect_environment(conn_type: &str, name: &str, host: &str) -> EnvironmentTag {
    let t = conn_type.to_ascii_lowercase();
    let n = name.to_ascii_lowercase();
    let h = host.trim().to_ascii_lowercase();
    if t == "prod" || t == "production" || n.contains("prod") {
        EnvironmentTag::Prod
    } else if t == "test"
        || t == "staging"
        || t == "stg"
        || n == "stg"
        || n.contains("-stg")
        || n.contains("_stg")
        || n.starts_with("stg-")
        || n.starts_with("stg_")
        || n.contains("stag")
        || n.contains("uat")
    {
        EnvironmentTag::Staging
    } else if n == "dev"
        || n.contains("-dev")
        || n.contains("_dev")
        || n.starts_with("dev-")
        || n.starts_with("dev_")
        || n.contains("develop")
        || ((t == "dev" || t == "development")
            && !matches!(h.as_str(), "" | "localhost" | "127.0.0.1" | "::1")
            && !n.contains("local")
            && !n.contains("docker"))
    {
        EnvironmentTag::Development
    } else {
        EnvironmentTag::Local
    }
}

fn slugify_profile_name(name: &str, fallback_id: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in name.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == '_' {
            slug.push(lower);
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    let trimmed = slug.trim_matches('-').to_string();
    if !trimmed.is_empty() && validate_profile_name(&trimmed).is_ok() {
        return trimmed;
    }
    let fb: String = fallback_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .map(|c| c.to_ascii_lowercase())
        .take(32)
        .collect();
    if validate_profile_name(&fb).is_ok() {
        fb
    } else {
        "dbeaver-conn".to_string()
    }
}

fn parse_host_port_db_from_dbeaver_url(raw: &str) -> Option<(String, Option<u16>, Option<String>)> {
    let normalized = raw.strip_prefix("jdbc:").unwrap_or(raw);
    let parsed = url::Url::parse(normalized).ok()?;
    let host = parsed.host_str()?.to_string();
    let port = parsed.port();
    let db = parsed
        .path()
        .trim_start_matches('/')
        .split('/')
        .next()
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    Some((host, port, db))
}

struct CredentialProbe {
    creds: HashMap<String, (Option<String>, bool)>,
    readable: bool,
    note: Option<String>,
}

fn probe_credentials_metadata(workspace_dir: &Path) -> CredentialProbe {
    let cred_path = workspace_dir.join("credentials-config.json");
    if !cred_path.exists() {
        return CredentialProbe {
            creds: HashMap::new(),
            readable: false,
            note: Some("No credentials-config.json found; importing metadata only.".into()),
        };
    }
    match decrypt_dbeaver_credentials_in_memory(workspace_dir) {
        Ok(map) => {
            // Immediately drop SecretString passwords, keeping only non-secret username & presence flag.
            let creds = map
                .into_iter()
                .map(|(k, v)| (k, (v.username, v.password.is_some())))
                .collect();
            CredentialProbe {
                creds,
                readable: true,
                note: None,
            }
        }
        Err(err) => CredentialProbe {
            creds: HashMap::new(),
            readable: false,
            note: Some(format!(
                "Saved passwords could not be auto-decrypted ({err}); metadata will still be imported cleanly."
            )),
        },
    }
}

fn decrypt_dbeaver_credentials_in_memory(
    workspace_dir: &Path,
) -> Result<HashMap<String, DbeaverCredential>> {
    let cred_path = workspace_dir.join("credentials-config.json");
    if !cred_path.exists() {
        return Ok(HashMap::new());
    }

    let mut raw_bytes = Zeroizing::new(fs::read(&cred_path)?);
    if raw_bytes.len() <= 16 {
        // Might be plain JSON or truncated
        if let Ok(text) = std::str::from_utf8(&raw_bytes)
            && let Ok(val) = serde_json::from_str::<Value>(text)
        {
            return extract_credentials_from_json(&val);
        }
        return Err(QdxError::Config(
            "DBeaver credentials file too short or locked with a master password".into(),
        ));
    }

    // Check if unencrypted JSON directly
    if raw_bytes.first() == Some(&b'{')
        && let Ok(text) = std::str::from_utf8(&raw_bytes)
        && let Ok(val) = serde_json::from_str::<Value>(text)
    {
        return extract_credentials_from_json(&val);
    }

    let (iv, ct) = raw_bytes.split_at(16);
    if ct.is_empty() || ct.len() % 16 != 0 {
        return Err(QdxError::Config(
            "DBeaver credentials format unsupported (Enterprise or master-password protected)"
                .into(),
        ));
    }

    type Aes128CbcDec = cbc::Decryptor<Aes128>;
    let mut buf = Zeroizing::new(ct.to_vec());
    let decryptor = Aes128CbcDec::new_from_slices(&DBEAVER_COMMUNITY_KEY, iv)
        .map_err(|err| QdxError::Config(format!("AES key/IV init error: {err}")))?;
    let decrypted = decryptor
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| QdxError::Config("master password or Enterprise encryption in use".into()))?;

    let json_text = std::str::from_utf8(decrypted)
        .map_err(|_| QdxError::Config("master password or non-UTF8 credentials payload".into()))?;
    let mut parsed: Value = serde_json::from_str(json_text).map_err(|_| {
        QdxError::Config("master password required or unrecognized credentials JSON".into())
    })?;
    raw_bytes.zeroize();

    let out = extract_credentials_from_json(&parsed)?;
    scrub_json_strings(&mut parsed);
    Ok(out)
}

fn extract_credentials_from_json(val: &Value) -> Result<HashMap<String, DbeaverCredential>> {
    let mut result = HashMap::new();
    let Some(root) = val.as_object() else {
        return Ok(result);
    };
    for (conn_id, entry) in root {
        let conn_sec = entry.get("#connection");
        let username = conn_sec
            .and_then(|c| c.get("user").or_else(|| c.get("username")))
            .and_then(Value::as_str)
            .or_else(|| entry.get("user").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let password = conn_sec
            .and_then(|c| c.get("password"))
            .and_then(Value::as_str)
            .or_else(|| entry.get("password").and_then(Value::as_str))
            .filter(|s| !s.is_empty())
            .map(SecretString::new);
        if username.is_some() || password.is_some() {
            result.insert(conn_id.clone(), DbeaverCredential { username, password });
        }
    }
    Ok(result)
}

fn scrub_json_strings(val: &mut Value) {
    match val {
        Value::String(s) => s.zeroize(),
        Value::Array(arr) => {
            for item in arr {
                scrub_json_strings(item);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                scrub_json_strings(v);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::MemorySecretStore;
    use aes::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
    use std::sync::Arc;
    use tempfile::TempDir;

    #[test]
    fn discovers_and_imports_dbeaver_workspace_with_community_credentials() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("dbeaver");
        fs::create_dir_all(&ws).unwrap();

        let data_sources = serde_json::json!({
            "connections": {
                "pg-1": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "app-stg",
                    "configuration": {
                        "type": "dev",
                        "host": "localhost",
                        "port": "5432",
                        "database": "app",
                        "provider-properties": {
                            "@dbeaver-show-non-default-db@": "true",
                            "@dbeaver-show-template-db@": "false"
                        }
                    }
                },
                "sqlite-1": {
                    "provider": "sqlite",
                    "driver": "sqlite-jdbc",
                    "name": "Local SQLite",
                    "configuration": { "database": "local.db" }
                }
            }
        });
        fs::write(
            ws.join("data-sources.json"),
            serde_json::to_vec_pretty(&data_sources).unwrap(),
        )
        .unwrap();

        // Encrypt credentials-config.json using DBeaver Community AES-128-CBC format
        let creds_json = serde_json::json!({
            "pg-1": {
                "#connection": {
                    "user": "postgres",
                    "password": "db_secret_pw"
                }
            }
        });
        let pt = serde_json::to_vec(&creds_json).unwrap();
        let iv: [u8; 16] = [1; 16];
        let mut buf = vec![0u8; pt.len() + 16];
        buf[..pt.len()].copy_from_slice(&pt);
        type Aes128CbcEnc = cbc::Encryptor<Aes128>;
        let ct = Aes128CbcEnc::new_from_slices(&DBEAVER_COMMUNITY_KEY, &iv)
            .unwrap()
            .encrypt_padded_mut::<Pkcs7>(&mut buf, pt.len())
            .unwrap();
        let mut file_bytes = Vec::from(iv);
        file_bytes.extend_from_slice(ct);
        fs::write(ws.join("credentials-config.json"), &file_bytes).unwrap();

        let discovery = discover_dbeaver_workspace(Some(&ws)).unwrap();
        assert!(discovery.credentials_readable);
        assert_eq!(discovery.candidates.len(), 2);

        let pg = discovery
            .candidates
            .iter()
            .find(|c| c.id == "pg-1")
            .unwrap();
        assert_eq!(pg.driver_kind, Some(DriverKind::Postgres));
        assert_eq!(pg.env, EnvironmentTag::Staging);
        assert_eq!(pg.username.as_deref(), Some("postgres"));
        assert!(pg.has_saved_password);
        assert!(pg.show_all_databases);

        let sq = discovery
            .candidates
            .iter()
            .find(|c| c.id == "sqlite-1")
            .unwrap();
        assert_eq!(sq.driver_kind, Some(DriverKind::Sqlite));
        assert!(sq.selected);
        assert_eq!(sq.catalog_id, "sqlite");
        assert_eq!(sq.tls_mode, TlsMode::Disable);
        assert_eq!(sq.uri_template.as_deref(), Some("sqlite://local.db"));

        let secrets = Arc::new(MemorySecretStore::new());
        let store =
            ProfileStore::with_path_and_secrets(dir.path().join("connections.toml"), secrets);

        let report = import_dbeaver_candidates(
            &store,
            &discovery,
            &["pg-1".into(), "sqlite-1".into()],
            true,
            false,
        )
        .unwrap();
        assert_eq!(report.imported, vec!["local-sqlite", "app-stg"]);
        assert!(report.skipped.is_empty());
        // The DBeaver connection has no SSL setting: it is imported fail-closed and reported.
        assert_eq!(
            report.warnings,
            vec![
                "app-stg: no TLS setting found in DBeaver; imported with tls_mode 'require' (edit the profile if this server does not support TLS)".to_string()
            ]
        );

        let resolved = store.resolve_secret("app-stg").unwrap();
        assert!(resolved.expose().contains("postgres:db_secret_pw@"));
        assert_eq!(
            store.get_profile("app-stg").unwrap().tls_mode,
            TlsMode::Require
        );
        assert!(resolved.expose().ends_with("?sslmode=require"));

        let on_disk = fs::read_to_string(store.manifest_path()).unwrap();
        assert!(!on_disk.contains("db_secret_pw"));
        assert!(on_disk.contains("username = \"postgres\""));
        assert!(store.get_profile("app-stg").unwrap().show_all_databases);

        // The file needs no TLS and gets none; only the server's missing setting was reported.
        let sqlite = store.get_profile("local-sqlite").unwrap();
        assert_eq!(sqlite.driver, DriverKind::Sqlite);
        assert_eq!(sqlite.database.as_deref(), Some("local.db"));
        assert_eq!(sqlite.tls_mode, TlsMode::Disable);
        assert_eq!(
            store.resolve_secret("local-sqlite").unwrap().expose(),
            "sqlite://local.db"
        );
    }

    #[test]
    fn maps_mysql_and_mariadb_connections_to_their_drivers() {
        assert_eq!(
            map_dbeaver_driver("mysql", "com.mysql.cj.jdbc.Driver"),
            ("mysql", Some(DriverKind::Mysql))
        );
        // MariaDB is matched before MySQL: its driver names both.
        assert_eq!(
            map_dbeaver_driver("mariadb", "org.mariadb.jdbc.Driver"),
            ("mariadb", Some(DriverKind::MariaDb))
        );
        assert_eq!(
            map_dbeaver_driver("MySQL", "MySQL"),
            ("mysql", Some(DriverKind::Mysql))
        );
    }

    #[test]
    fn maps_clickhouse_connections_to_the_clickhouse_driver() {
        assert_eq!(
            map_dbeaver_driver("clickhouse", "com.clickhouse.jdbc"),
            ("clickhouse", Some(DriverKind::ClickHouse))
        );
        assert_eq!(
            map_dbeaver_driver("duckdb", "duckdb_jdbc"),
            ("duckdb", Some(DriverKind::DuckDb))
        );
    }

    #[test]
    fn imports_dbeaver_duckdb_files_named_by_their_jdbc_url() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("dbeaver");
        fs::create_dir_all(&ws).unwrap();
        let data_sources = serde_json::json!({
            "connections": {
                "quack-1": {
                    "provider": "duckdb",
                    "driver": "duckdb_jdbc",
                    "name": "Warehouse",
                    "configuration": { "url": "jdbc:duckdb:/data/app/warehouse.duckdb" }
                },
                "quack-2": {
                    "provider": "duckdb",
                    "driver": "duckdb_jdbc",
                    "name": "Scratch",
                    "configuration": { "url": "jdbc:duckdb:" }
                },
                "quack-3": {
                    "provider": "duckdb",
                    "driver": "duckdb_jdbc",
                    "name": "Memory",
                    "configuration": { "url": "jdbc:duckdb:memory", "database": "/stale.duckdb" }
                }
            }
        });
        fs::write(
            ws.join("data-sources.json"),
            serde_json::to_vec_pretty(&data_sources).unwrap(),
        )
        .unwrap();

        let discovery = discover_dbeaver_workspace(Some(&ws)).unwrap();
        let uri_of = |id: &str| {
            discovery
                .candidates
                .iter()
                .find(|c| c.id == id)
                .unwrap()
                .uri_template
                .clone()
        };
        // The file the URL names, kept as the path it is; no URL path is the in-memory
        // database, which is also what `jdbc:duckdb:memory` spells.
        assert_eq!(
            uri_of("quack-1").as_deref(),
            Some("duckdb:///data/app/warehouse.duckdb")
        );
        assert_eq!(uri_of("quack-2").as_deref(), Some("duckdb://:memory:"));
        assert_eq!(uri_of("quack-3").as_deref(), Some("duckdb://:memory:"));
        for candidate in &discovery.candidates {
            assert_eq!(candidate.driver_kind, Some(DriverKind::DuckDb));
            assert!(candidate.selected);
            assert_eq!(candidate.tls_mode, TlsMode::Disable);
        }
    }

    #[test]
    fn imports_dbeaver_sqlite_files_named_by_their_jdbc_url() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("dbeaver");
        fs::create_dir_all(&ws).unwrap();
        let data_sources = serde_json::json!({
            "connections": {
                "app-1": {
                    "provider": "sqlite",
                    "driver": "sqlite_jdbc",
                    "name": "App",
                    "configuration": { "url": "jdbc:sqlite:/data/app/db.sqlite3" }
                },
                "scratch-2": {
                    "provider": "sqlite",
                    "driver": "sqlite_jdbc",
                    "name": "Scratch",
                    "configuration": { "url": "jdbc:sqlite::memory:" }
                },
                "url-override-3": {
                    "provider": "sqlite",
                    "driver": "sqlite_jdbc",
                    "name": "Overridden",
                    "configuration": { "url": "jdbc:sqlite:/from-url.db", "database": "/stale.db" }
                },
                "unknown-4": {
                    "provider": "some-new-db",
                    "driver": "some-new-db",
                    "name": "Future",
                    "configuration": { "host": "localhost" }
                }
            }
        });
        fs::write(
            ws.join("data-sources.json"),
            serde_json::to_vec_pretty(&data_sources).unwrap(),
        )
        .unwrap();

        let discovery = discover_dbeaver_workspace(Some(&ws)).unwrap();
        let uri_of = |id: &str| {
            discovery
                .candidates
                .iter()
                .find(|c| c.id == id)
                .unwrap()
                .uri_template
                .clone()
        };
        // The file the URL names, kept as the path it is.
        assert_eq!(
            uri_of("app-1").as_deref(),
            Some("sqlite:///data/app/db.sqlite3")
        );
        assert_eq!(uri_of("scratch-2").as_deref(), Some("sqlite://:memory:"));
        assert_eq!(
            uri_of("url-override-3").as_deref(),
            Some("sqlite:///from-url.db")
        );
        // A driver qdx does not speak stays unselected, whatever it was catalogued as.
        let unknown = discovery
            .candidates
            .iter()
            .find(|c| c.id == "unknown-4")
            .unwrap();
        assert_eq!(unknown.driver_kind, None);
        assert!(!unknown.selected && unknown.uri_template.is_none());
    }

    #[test]
    fn imports_dbeaver_redis_connections_as_redis_profiles() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("dbeaver");
        fs::create_dir_all(&ws).unwrap();
        let data_sources = serde_json::json!({
            "connections": {
                "redis-1": {
                    "provider": "redis",
                    "driver": "redis",
                    "name": "Local Cache",
                    "configuration": { "host": "localhost", "port": "6379", "database": "0" }
                }
            }
        });
        fs::write(
            ws.join("data-sources.json"),
            serde_json::to_vec_pretty(&data_sources).unwrap(),
        )
        .unwrap();

        let discovery = discover_dbeaver_workspace(Some(&ws)).unwrap();
        assert_eq!(discovery.candidates.len(), 1);
        let candidate = &discovery.candidates[0];
        assert_eq!(candidate.catalog_id, "redis");
        assert_eq!(candidate.driver_kind, Some(DriverKind::Redis));
        assert!(candidate.selected);
        assert_eq!(candidate.port, Some(6379));
        // No TLS setting in DBeaver: the fail-closed default for the environment, carried by
        // the scheme and fragment of a Redis URI.
        assert_eq!(
            candidate.uri_template.as_deref(),
            Some("rediss://localhost:6379/0#insecure")
        );

        let store = ProfileStore::with_path_and_secrets(
            dir.path().join("connections.toml"),
            Arc::new(MemorySecretStore::new()),
        );
        let report =
            import_dbeaver_candidates(&store, &discovery, &["redis-1".into()], false, false)
                .unwrap();
        assert_eq!(report.imported, vec!["local-cache"]);
        assert!(report.skipped.is_empty());
        let profile = store.get_profile("local-cache").unwrap();
        assert_eq!(profile.driver, DriverKind::Redis);
        assert_eq!(profile.port, Some(6379));
        assert_eq!(profile.database.as_deref(), Some("0"));
        assert_eq!(profile.tls_mode, TlsMode::Require);
        assert_eq!(
            store.resolve_secret("local-cache").unwrap().expose(),
            "rediss://localhost:6379/0#insecure"
        );
    }

    #[test]
    fn falls_back_gracefully_when_master_password_blocks_decryption() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("dbeaver");
        fs::create_dir_all(&ws).unwrap();

        let data_sources = serde_json::json!({
            "connections": {
                "mongo-1": {
                    "provider": "mongodb",
                    "driver": "mongo-jdbc",
                    "name": "Prod Analytics Mongo",
                    "type": "prod",
                    "configuration": {
                        "host": "mongo.example.com",
                        "port": "27017",
                        "database": "events",
                        "user": "ro"
                    }
                }
            }
        });
        fs::write(
            ws.join("data-sources.json"),
            serde_json::to_vec_pretty(&data_sources).unwrap(),
        )
        .unwrap();
        // Write bogus ciphertext simulating a master password
        fs::write(ws.join("credentials-config.json"), [9u8; 48]).unwrap();

        let discovery = discover_dbeaver_workspace(Some(&ws)).unwrap();
        assert!(!discovery.credentials_readable);
        assert!(discovery.credentials_note.is_some());
        assert_eq!(discovery.candidates[0].env, EnvironmentTag::Prod);
        // No SSL setting in DBeaver: a prod-tagged import fails closed instead of `prefer`.
        assert_eq!(discovery.candidates[0].tls_mode, TlsMode::VerifyFull);
        assert!(!discovery.candidates[0].tls_mode_explicit);
        assert!(
            discovery.candidates[0]
                .uri_template
                .as_deref()
                .is_some_and(|u| u.ends_with("?tls=true")),
            "{:?}",
            discovery.candidates[0].uri_template
        );
    }

    #[test]
    fn respects_dbeaver_ssl_handler_and_properties() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("dbeaver");
        fs::create_dir_all(&ws).unwrap();

        let data_sources = serde_json::json!({
            "connections": {
                "prod-default": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "prod-default",
                    "configuration": { "type": "prod", "host": "db.internal", "database": "app" }
                },
                "prod-ssl-verify": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "prod-ssl-verify",
                    "configuration": {
                        "type": "prod",
                        "host": "db.internal",
                        "database": "app",
                        "handlers": {
                            "postgre_ssl": {
                                "enabled": true,
                                "properties": { "ssl.mode": "verify-full" }
                            }
                        }
                    }
                },
                "prod-ssl-enabled": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "prod-ssl-enabled",
                    "configuration": {
                        "type": "prod",
                        "host": "db.internal",
                        "database": "app",
                        "handlers": { "ssl": { "enabled": true } }
                    }
                },
                "prod-ssl-on": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "prod-ssl-on",
                    "configuration": {
                        "type": "prod",
                        "host": "db.internal",
                        "database": "app",
                        "properties": { "ssl": true }
                    }
                },
                "dev-ssl-required": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "dev-ssl-required",
                    "configuration": {
                        "type": "dev",
                        "host": "db.internal",
                        "database": "app",
                        "properties": { "sslmode": "require" }
                    }
                },
                "prod-ssl-verify-ca": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "prod-ssl-verify-ca",
                    "configuration": {
                        "type": "prod",
                        "host": "db.internal",
                        "database": "app",
                        "handlers": {
                            "postgre_ssl": {
                                "enabled": true,
                                "properties": { "ssl.mode": "verify-ca" }
                            }
                        }
                    }
                },
                "prod-ssl-prefer": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "prod-ssl-prefer",
                    "configuration": {
                        "type": "prod",
                        "host": "db.internal",
                        "database": "app",
                        "properties": { "sslmode": "prefer" }
                    }
                },
                "dev-default": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "dev-default",
                    "configuration": { "type": "dev", "host": "db.internal", "database": "app" }
                },
                "dev-ssl-disabled": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "dev-ssl-disabled",
                    "configuration": {
                        "type": "dev",
                        "host": "db.internal",
                        "database": "app",
                        "properties": { "ssl": false }
                    }
                }
            }
        });
        fs::write(
            ws.join("data-sources.json"),
            serde_json::to_vec_pretty(&data_sources).unwrap(),
        )
        .unwrap();

        let discovery = discover_dbeaver_workspace(Some(&ws)).unwrap();
        let find = |name: &str| {
            let candidate = discovery
                .candidates
                .iter()
                .find(|c| c.name == name)
                .unwrap();
            (
                candidate.env,
                candidate.tls_mode,
                candidate.tls_mode_explicit,
            )
        };
        // No SSL setting: fail closed with the environment default instead of `prefer`.
        assert_eq!(find("prod-default"), (EnvironmentTag::Prod, TlsMode::VerifyFull, false));
        assert_eq!(find("dev-default"), (EnvironmentTag::Development, TlsMode::Require, false));

        // Explicit DBeaver settings are reproduced, never downgraded, and a mode string naming
        // `require` is taken at its word.
        assert_eq!(find("prod-ssl-verify"), (EnvironmentTag::Prod, TlsMode::VerifyFull, true));
        assert_eq!(find("prod-ssl-verify-ca"), (EnvironmentTag::Prod, TlsMode::VerifyFull, true));
        assert_eq!(find("prod-ssl-prefer"), (EnvironmentTag::Prod, TlsMode::Prefer, true));
        assert_eq!(find("dev-ssl-required"), (EnvironmentTag::Development, TlsMode::Require, true));
        assert_eq!(find("dev-ssl-disabled"), (EnvironmentTag::Development, TlsMode::Disable, true));

        // TLS switched on without a mode named fails closed to the strict mode, whether an SSL
        // handler or a bare `ssl` property turned it on.
        assert_eq!(find("prod-ssl-enabled"), (EnvironmentTag::Prod, TlsMode::VerifyFull, true));
        assert_eq!(find("prod-ssl-on"), (EnvironmentTag::Prod, TlsMode::VerifyFull, true));
    }

    #[test]
    fn dbeaver_ssl_mode_strings_never_downgrade_verify_ca_to_require() {
        assert_eq!(parse_ssl_mode_str("verify-ca"), Some(TlsMode::VerifyFull));
        assert_eq!(parse_ssl_mode_str("verify_ca"), Some(TlsMode::VerifyFull));
        assert_eq!(parse_ssl_mode_str(" Verify-Full "), Some(TlsMode::VerifyFull));
        assert_eq!(parse_ssl_mode_str("verify_full"), Some(TlsMode::VerifyFull));
        assert_eq!(parse_ssl_mode_str("require"), Some(TlsMode::Require));
        assert_eq!(parse_ssl_mode_str("prefer"), Some(TlsMode::Prefer));
        assert_eq!(parse_ssl_mode_str("allow"), Some(TlsMode::Prefer));
        assert_eq!(parse_ssl_mode_str("disable"), Some(TlsMode::Disable));
        assert_eq!(parse_ssl_mode_str("whatever"), None);

        // The same mapping applies when the value comes from a connection configuration.
        let cfg = serde_json::json!({ "properties": { "sslmode": "verify-ca" } });
        assert_eq!(detect_dbeaver_tls_mode(&cfg, EnvironmentTag::Local), (TlsMode::VerifyFull, true));
    }

    #[test]
    fn dbeaver_ssl_mode_strings_accept_connector_j_spellings() {
        // The `sslMode` values of MySQL Connector/J are read as the driver means them, in any
        // letter case and with surrounding whitespace, like the PostgreSQL spellings.
        for (raw, expected) in [
            ("verify_identity", TlsMode::VerifyFull),
            ("VERIFY_IDENTITY", TlsMode::VerifyFull),
            (" Verify-Identity ", TlsMode::VerifyFull),
            ("VERIFY_CA", TlsMode::VerifyFull),
            ("required", TlsMode::Require),
            ("REQUIRED", TlsMode::Require),
            ("disabled", TlsMode::Disable),
            ("DISABLED", TlsMode::Disable),
            ("preferred", TlsMode::Prefer),
            ("PREFERRED", TlsMode::Prefer),
        ] {
            assert_eq!(parse_ssl_mode_str(raw), Some(expected), "{raw:?}");
        }

        // A partial or otherwise unknown spelling is not a mode: it stays unrecognized, so that
        // the caller fails closed instead of guessing one.
        for unknown in ["verify", "identity", "verify-server-certificate", "on", "true", ""] {
            assert_eq!(parse_ssl_mode_str(unknown), None, "{unknown:?}");
        }
    }

    #[test]
    fn dbeaver_ssl_handler_with_an_unreadable_mode_fails_closed() {
        let handler = |properties: Value| {
            serde_json::json!({
                "handlers": { "mysql_ssl": { "enabled": true, "properties": properties } }
            })
        };

        // The handler names a TLS mode, but not one qdx can read: the connection is imported
        // with the strict mode, never with the unverified `require`.
        for unreadable in [
            serde_json::json!({ "sslMode": "some-future-mode" }),
            serde_json::json!({ "ssl.mode": "" }),
            serde_json::json!({ "sslmode": "on" }),
            serde_json::json!({ "sslmode": 1 }),
            serde_json::json!({ "sslmode": null }),
        ] {
            let cfg = handler(unreadable.clone());
            assert_eq!(
                explicit_dbeaver_tls_mode(&cfg),
                Some(TlsMode::VerifyFull),
                "{unreadable}"
            );
            // It counts as an explicit setting, so the import does not report the connection as
            // carrying no TLS setting either.
            assert_eq!(
                detect_dbeaver_tls_mode(&cfg, EnvironmentTag::Development),
                (TlsMode::VerifyFull, true),
                "{unreadable}"
            );
        }

        // A handler that only switches TLS on names no level of verification either, so it
        // fails closed the same way: `require` would encrypt the connection while
        // authenticating nobody.
        for no_mode in [
            serde_json::json!({}),
            serde_json::json!({ "useSSL": "true", "connectTimeout": "10" }),
        ] {
            assert_eq!(
                explicit_dbeaver_tls_mode(&handler(no_mode.clone())),
                Some(TlsMode::VerifyFull),
                "{no_mode}"
            );
        }
        assert_eq!(
            explicit_dbeaver_tls_mode(&serde_json::json!({
                "handlers": { "mysql_ssl": { "enabled": true } }
            })),
            Some(TlsMode::VerifyFull)
        );

        // The Connector/J spellings are read as the driver means them; `required` is the one
        // that imports as `require`.
        for (mode, expected) in [
            ("VERIFY_IDENTITY", TlsMode::VerifyFull),
            ("VERIFY_CA", TlsMode::VerifyFull),
            ("REQUIRED", TlsMode::Require),
            ("PREFERRED", TlsMode::Prefer),
            ("DISABLED", TlsMode::Disable),
        ] {
            assert_eq!(
                explicit_dbeaver_tls_mode(&handler(serde_json::json!({ "sslMode": mode }))),
                Some(expected),
                "{mode}"
            );
        }
    }

    #[test]
    fn dbeaver_ssl_property_switched_on_without_a_mode_fails_closed() {
        // A bare `ssl` switch says that TLS is used, not that the server is verified, so the
        // connection takes the strict mode for it: `require` would encrypt the connection
        // while authenticating nobody.
        for switched_on in [
            serde_json::json!({ "properties": { "ssl": true } }),
            serde_json::json!({ "properties": { "ssl": "true" } }),
            serde_json::json!({ "properties": { "ssl": "TRUE", "connectTimeout": "10" } }),
        ] {
            assert_eq!(
                explicit_dbeaver_tls_mode(&switched_on),
                Some(TlsMode::VerifyFull),
                "{switched_on}"
            );
            // It is an explicit setting, so the import does not report the connection as
            // carrying no TLS setting.
            assert_eq!(
                detect_dbeaver_tls_mode(&switched_on, EnvironmentTag::Development),
                (TlsMode::VerifyFull, true),
                "{switched_on}"
            );
        }

        // `require` is imported only when a mode string names it, and a mode string is read
        // even next to a bare switch, which then does not decide.
        let named = [
            (serde_json::json!({ "sslmode": "require" }), TlsMode::Require),
            (serde_json::json!({ "ssl": true, "sslMode": "REQUIRED" }), TlsMode::Require),
            (serde_json::json!({ "ssl": false, "sslmode": "verify-full" }), TlsMode::VerifyFull),
        ];
        for (props, expected) in named {
            let cfg = serde_json::json!({ "properties": props });
            assert_eq!(explicit_dbeaver_tls_mode(&cfg), Some(expected), "{cfg}");
        }

        // Switched off is off.
        for switched_off in [
            serde_json::json!({ "properties": { "ssl": false } }),
            serde_json::json!({ "properties": { "ssl": "false" } }),
        ] {
            assert_eq!(
                explicit_dbeaver_tls_mode(&switched_off),
                Some(TlsMode::Disable),
                "{switched_off}"
            );
        }
    }

    #[test]
    fn dbeaver_connections_without_ssl_setting_fail_closed_per_environment() {
        let no_ssl = serde_json::json!({ "host": "db.internal", "database": "app" });
        assert_eq!(
            detect_dbeaver_tls_mode(&no_ssl, EnvironmentTag::Prod),
            (TlsMode::VerifyFull, false)
        );
        assert_eq!(
            detect_dbeaver_tls_mode(&no_ssl, EnvironmentTag::Staging),
            (TlsMode::Require, false)
        );
        assert_eq!(
            detect_dbeaver_tls_mode(&no_ssl, EnvironmentTag::Development),
            (TlsMode::Require, false)
        );
        assert_eq!(
            detect_dbeaver_tls_mode(&no_ssl, EnvironmentTag::Local),
            (TlsMode::Require, false)
        );

        // A disabled SSL handler is not an explicit setting either.
        let disabled_handler =
            serde_json::json!({ "handlers": { "ssl": { "enabled": false, "properties": { "sslmode": "verify-full" } } } });
        assert_eq!(
            detect_dbeaver_tls_mode(&disabled_handler, EnvironmentTag::Prod),
            (TlsMode::VerifyFull, false)
        );

        let explicit_prefer =
            serde_json::json!({ "properties": { "sslmode": "prefer" } });
        assert_eq!(
            detect_dbeaver_tls_mode(&explicit_prefer, EnvironmentTag::Prod),
            (TlsMode::Prefer, true)
        );
    }

    #[test]
    fn import_warns_only_for_connections_without_explicit_tls() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("dbeaver");
        fs::create_dir_all(&ws).unwrap();

        let data_sources = serde_json::json!({
            "connections": {
                "pg-plain": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "plain-pg",
                    "configuration": { "host": "localhost", "database": "app", "user": "app" }
                },
                "pg-secure": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "secure-pg",
                    "configuration": {
                        "host": "localhost",
                        "database": "app",
                        "user": "app",
                        "properties": { "sslmode": "verify-full" }
                    }
                }
            }
        });
        fs::write(
            ws.join("data-sources.json"),
            serde_json::to_vec_pretty(&data_sources).unwrap(),
        )
        .unwrap();

        let discovery = discover_dbeaver_workspace(Some(&ws)).unwrap();
        let store = ProfileStore::with_path_and_secrets(
            dir.path().join("connections.toml"),
            Arc::new(MemorySecretStore::new()),
        );

        let report = import_dbeaver_candidates(
            &store,
            &discovery,
            &["pg-plain".into(), "pg-secure".into()],
            false,
            false,
        )
        .unwrap();

        assert_eq!(report.imported.len(), 2);
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].starts_with("plain-pg: no TLS setting found in DBeaver"));
        assert!(report.warnings[0].contains("tls_mode 'require'"));
        assert_eq!(
            store.resolve_secret("plain-pg").unwrap().expose(),
            "postgres://app@localhost:5432/app?sslmode=require"
        );
        assert_eq!(
            store.get_profile("secure-pg").unwrap().tls_mode,
            TlsMode::VerifyFull
        );
        assert_eq!(
            store.resolve_secret("secure-pg").unwrap().expose(),
            "postgres://app@localhost:5432/app?sslmode=verify-full"
        );
    }

    #[test]
    fn detects_local_development_staging_and_production_environments() {
        assert_eq!(
            detect_environment("dev", "docker-postgres", "127.0.0.1"),
            EnvironmentTag::Local
        );
        assert_eq!(
            detect_environment("dev", "acme-app-dev", "dev.internal"),
            EnvironmentTag::Development
        );
        assert_eq!(
            detect_environment("development", "shared-db", "10.0.1.5"),
            EnvironmentTag::Development
        );
        assert_eq!(
            detect_environment("stg", "core_staging", "stg.internal"),
            EnvironmentTag::Staging
        );
        assert_eq!(
            detect_environment("prod", "acme-app-prod", "prod.internal"),
            EnvironmentTag::Prod
        );
    }
}
