//! 5-tier variable interpolation with dynamic (`$...`) variables.
//!
//! Tier precedence (highest first): `Dynamic` > `local` > `iteration_data` >
//! `environment` > `collection` > `globals`. Templates use `{{name}}` syntax
//! with optional inner whitespace and support bounded nesting; unknown tokens
//! are left intact so a template never fails to render just because one
//! variable is missing. Expansion is bounded by [`MAX_TEMPLATE_DEPTH`] and
//! [`MAX_EXPANDED_BYTES`] to stop recursive or oversized templates from
//! exhausting memory.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use chrono::{SecondsFormat, Utc};
use ring::rand::{SecureRandom, SystemRandom};
use url::Url;
use uuid::Uuid;

use crate::error::{ApiError, Result};
use crate::model::{
    KeyValueRow, MAX_EXPANDED_BYTES, MAX_TEMPLATE_DEPTH, ResolvedVariableSpan, VariableScope,
};

/// Mask shown for secret values in previews, logs, and snippets.
pub const SECRET_MASK: &str = "••••••••";
/// Upper bound for a single non-secret preview emitted by `inspect_template`.
const MAX_PREVIEW_CHARS: usize = 512;
/// Bound on the interpolated URL/header strings handed to helper builders.
const MAX_HELPER_EXPANSION_BYTES: usize = 4 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Dynamic variables ($guid, $timestamp, ...)
// ---------------------------------------------------------------------------

const FIRST_NAMES: &[&str] = &[
    "Ada", "Grace", "Alan", "Linus", "Margaret", "Barbara", "Dennis", "Radia", "Anita", "Ken",
];
const LAST_NAMES: &[&str] = &[
    "Lovelace", "Hamilton", "Turing", "Torvalds", "Ritchie", "Thompson", "Liskov", "Johnson",
    "Carmack", "Wozniak",
];
const LOREM_WORDS: &[&str] = &[
    "lorem",
    "ipsum",
    "dolor",
    "sit",
    "amet",
    "consectetur",
    "adipiscing",
    "elit",
    "tempor",
    "incididunt",
    "labore",
    "dolore",
    "magna",
    "aliqua",
];

const ALNUM_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Fills `buf` with cryptographically secure random bytes, or `None` when the
/// system RNG is unavailable.
fn random_bytes(n: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; n];
    SystemRandom::new().fill(&mut buf).ok()?;
    Some(buf)
}

fn random_u32() -> u32 {
    random_bytes(4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map_or(0, u32::from_le_bytes)
}

fn pick<'a>(list: &[&'a str]) -> &'a str {
    list[(random_u32() as usize) % list.len()]
}

fn random_alnum(len: usize) -> String {
    (0..len)
        .map(|_| ALNUM_CHARS[(random_u32() as usize) % ALNUM_CHARS.len()] as char)
        .collect()
}

fn random_hex(len_bytes: usize) -> String {
    random_bytes(len_bytes).map_or_else(|| "0".repeat(len_bytes * 2), hex::encode)
}

/// Resolves a Postman-style dynamic variable (`$guid`, `$timestamp`, ...)
/// to a freshly generated value. Unknown names return `None`.
#[must_use]
pub fn resolve_dynamic_var(name: &str) -> Option<String> {
    match name.trim() {
        "$guid" | "$uuid" | "$randomUUID" => Some(Uuid::new_v4().to_string()),
        "$timestamp" => Some(Utc::now().timestamp().to_string()),
        "$isoTimestamp" => Some(Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)),
        "$randomInt" => Some((random_u32() % 1001).to_string()),
        "$randomBoolean" => Some(if random_u32() & 1 == 0 { "true" } else { "false" }.into()),
        "$randomEmail" => Some(format!("user_{}@example.com", random_hex(6))),
        "$randomUserName" => Some(format!("user_{}", random_alnum(8))),
        "$randomFullName" => Some(format!("{} {}", pick(FIRST_NAMES), pick(LAST_NAMES))),
        "$randomFirstName" => Some(pick(FIRST_NAMES).to_string()),
        "$randomLastName" => Some(pick(LAST_NAMES).to_string()),
        "$randomIP" => {
            let b = random_bytes(4)?;
            Some(format!(
                "{}.{}.{}.{}",
                (b[0] % 223) + 1,
                b[1],
                b[2],
                b[3]
            ))
        }
        "$randomHexColor" => {
            let b = random_bytes(3)?;
            Some(format!("#{}", hex::encode(b)))
        }
        "$randomAlphaNumeric" => Some(random_alnum(10)),
        "$randomLoremWord" => Some(pick(LOREM_WORDS).to_string()),
        "$randomLoremSentence" => {
            let count = 6 + (random_u32() as usize) % 5;
            let mut sentence = String::new();
            for (i, word) in (0..count).map(|_| pick(LOREM_WORDS)).enumerate() {
                if i == 0 {
                    let mut cap = word.to_string();
                    if let Some(c) = cap.get_mut(..1) {
                        c.make_ascii_uppercase();
                    }
                    sentence.push_str(&cap);
                } else {
                    sentence.push(' ');
                    sentence.push_str(word);
                }
            }
            sentence.push('.');
            Some(sentence)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// VariableContext
// ---------------------------------------------------------------------------

/// The five variable tiers plus the set of keys whose values are secrets.
#[derive(Debug, Clone, Default)]
pub struct VariableContext {
    pub local: BTreeMap<String, String>,
    pub iteration_data: BTreeMap<String, String>,
    pub environment: BTreeMap<String, String>,
    pub collection: BTreeMap<String, String>,
    pub globals: BTreeMap<String, String>,
    /// Keys whose values must be marked `is_secret` and masked in previews/logs.
    pub secret_keys: HashSet<String>,
}

impl VariableContext {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn insert_pairs(
        map: &mut BTreeMap<String, String>,
        pairs: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) {
        for (k, v) in pairs {
            map.insert(k.into(), v.into());
        }
    }

    /// Builder: seed the `local` tier.
    #[must_use]
    pub fn with_local(
        mut self,
        pairs: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> Self {
        Self::insert_pairs(&mut self.local, pairs);
        self
    }

    /// Builder: seed the `iteration_data` tier (the current runner row).
    #[must_use]
    pub fn with_iteration_data(
        mut self,
        pairs: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> Self {
        Self::insert_pairs(&mut self.iteration_data, pairs);
        self
    }

    /// Builder: seed the `environment` tier.
    #[must_use]
    pub fn with_environment(
        mut self,
        pairs: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> Self {
        Self::insert_pairs(&mut self.environment, pairs);
        self
    }

    /// Builder: seed the `collection` tier.
    #[must_use]
    pub fn with_collection(
        mut self,
        pairs: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> Self {
        Self::insert_pairs(&mut self.collection, pairs);
        self
    }

    /// Builder: seed the `globals` tier.
    #[must_use]
    pub fn with_globals(
        mut self,
        pairs: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> Self {
        Self::insert_pairs(&mut self.globals, pairs);
        self
    }

    /// Builder: register keys whose values are secrets.
    #[must_use]
    pub fn with_secret_keys(mut self, keys: impl IntoIterator<Item = impl Into<String>>) -> Self {
        for k in keys {
            self.secret_keys.insert(k.into());
        }
        self
    }

    /// Marks `key` as secret.
    pub fn add_secret_key(&mut self, key: impl Into<String>) {
        self.secret_keys.insert(key.into());
    }

    /// Looks a key up in precedence order, returning the value and its scope.
    #[must_use]
    pub fn lookup(&self, key: &str) -> Option<(String, VariableScope)> {
        let key = key.trim();
        if key.is_empty() {
            return None;
        }
        for (map, scope) in [
            (&self.local, VariableScope::Local),
            (&self.iteration_data, VariableScope::IterationData),
            (&self.environment, VariableScope::Environment),
            (&self.collection, VariableScope::Collection),
            (&self.globals, VariableScope::Globals),
        ] {
            if let Some(value) = map.get(key) {
                return Some((value.clone(), scope));
            }
        }
        None
    }

    /// `true` when the key was registered as secret.
    #[must_use]
    pub fn is_secret_key(&self, key: &str) -> bool {
        self.secret_keys.contains(key.trim())
    }

    /// All non-empty secret values currently visible through any tier, in
    /// deterministic order. Feed these to [`redact_secrets`] before logging.
    #[must_use]
    pub fn secret_values(&self) -> Vec<String> {
        let keys: BTreeSet<&String> = self.secret_keys.iter().collect();
        keys.into_iter()
            .filter_map(|k| self.lookup(k))
            .map(|(v, _)| v)
            .filter(|v| !v.is_empty())
            .collect()
    }

    /// A copy of the context with all secret-keyed values removed, so secret
    /// templates interpolate to their intact `{{key}}` placeholder. Used for
    /// shareable artifacts (code snippets) that must never embed plaintext.
    #[must_use]
    pub fn public_view(&self) -> VariableContext {
        let strip = |m: &BTreeMap<String, String>| -> BTreeMap<String, String> {
            m.iter()
                .filter(|(k, _)| !self.secret_keys.contains(k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };
        VariableContext {
            local: strip(&self.local),
            iteration_data: strip(&self.iteration_data),
            environment: strip(&self.environment),
            collection: strip(&self.collection),
            globals: strip(&self.globals),
            secret_keys: HashSet::new(),
        }
    }

    /// Interpolates `{{name}}` tokens with depth and byte-size bounds.
    ///
    /// Unknown tokens are left intact; a token whose value itself contains
    /// `{{...}}` is expanded recursively up to [`MAX_TEMPLATE_DEPTH`] levels.
    ///
    /// # Errors
    /// - [`ApiError::Variable`] when nesting exceeds [`MAX_TEMPLATE_DEPTH`].
    /// - [`ApiError::Variable`] when the expansion exceeds [`MAX_EXPANDED_BYTES`].
    pub fn interpolate(&self, input: &str) -> Result<String> {
        let mut budget = MAX_EXPANDED_BYTES;
        self.expand(input, 0, &mut budget)
    }

    /// Like [`interpolate`](Self::interpolate) but with a caller-chosen byte
    /// budget (used by helper builders that allow slightly larger outputs).
    ///
    /// # Errors
    /// Same as [`interpolate`](Self::interpolate).
    pub fn interpolate_bounded(&self, input: &str, max_bytes: usize) -> Result<String> {
        let mut budget = max_bytes;
        self.expand(input, 0, &mut budget)
    }

    /// Core recursive expander. `budget` is the remaining output byte allowance.
    fn expand(&self, input: &str, depth: usize, budget: &mut usize) -> Result<String> {
        if depth > MAX_TEMPLATE_DEPTH {
            return Err(ApiError::Variable(format!(
                "template nesting exceeds the maximum depth of {MAX_TEMPLATE_DEPTH}"
            )));
        }
        let charge = |budget: &mut usize, n: usize| -> Result<()> {
            if n > *budget {
                return Err(ApiError::Variable(format!(
                    "template expansion exceeds the maximum size of {MAX_EXPANDED_BYTES} bytes"
                )));
            }
            *budget -= n;
            Ok(())
        };
        charge(budget, input.len())?;

        let mut out = String::with_capacity(input.len());
        let mut rest = input;
        while let Some(start) = rest.find("{{") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let Some(end) = after.find("}}") else {
                // Unclosed opening marker: keep the remainder verbatim.
                out.push_str(&rest[start..]);
                return Ok(out);
            };
            let raw_name = &after[..end];
            let token = &rest[start..start + 2 + end + 2];
            match self.resolve_name(raw_name, depth, budget)? {
                // The child expansion already charged its own output bytes
                // against the shared budget; do not charge them twice here.
                Some(value) => out.push_str(&value),
                None => out.push_str(token),
            }
            rest = &after[end + 2..];
        }
        out.push_str(rest);
        Ok(out)
    }

    /// Resolves a single token name to its value, or `None` when unknown.
    /// The name itself may contain nested templates.
    fn resolve_name(&self, raw_name: &str, depth: usize, budget: &mut usize) -> Result<Option<String>> {
        let name = if raw_name.contains("{{") {
            self.expand(raw_name, depth + 1, budget)?
        } else {
            raw_name.trim().to_string()
        };
        if let Some(value) = resolve_dynamic_var(&name) {
            return Ok(Some(value));
        }
        if let Some((value, _)) = self.lookup(&name) {
            // Expand nested templates inside the value, bounded by depth.
            let expanded = self.expand(&value, depth + 1, budget)?;
            return Ok(Some(expanded));
        }
        Ok(None)
    }

    /// Returns per-token metadata for UI highlighting: one span per `{{token}}`
    /// occurrence, with `resolved_preview` masked when the key is a secret.
    #[must_use]
    pub fn inspect_template(&self, input: &str) -> Vec<ResolvedVariableSpan> {
        let mut spans = Vec::new();
        let mut rest = input;
        while let Some(start) = rest.find("{{") {
            let after = &rest[start + 2..];
            let Some(end) = after.find("}}") else {
                break;
            };
            let raw_name = &after[..end];
            rest = &after[end + 2..];

            // Resolve the name (nested templates allowed, no byte budget).
            let mut unlimited = usize::MAX;
            let name = if raw_name.contains("{{") {
                self.expand(raw_name, 1, &mut unlimited)
                    .unwrap_or_else(|_| raw_name.trim().to_string())
            } else {
                raw_name.trim().to_string()
            };

            let (scope, preview) = if let Some(value) = resolve_dynamic_var(&name) {
                (VariableScope::Dynamic, value)
            } else if let Some((value, scope)) = self.lookup(&name) {
                let expanded = self
                    .expand(&value, 1, &mut unlimited)
                    .unwrap_or_else(|_| value.clone());
                (scope, expanded)
            } else {
                (VariableScope::Unresolved, String::new())
            };
            let is_secret = self.is_secret_key(&name) && scope != VariableScope::Unresolved;
            let resolved_preview = if is_secret {
                SECRET_MASK.to_string()
            } else {
                truncate_chars(&preview, MAX_PREVIEW_CHARS)
            };
            spans.push(ResolvedVariableSpan {
                key: name,
                scope,
                is_secret,
                resolved_preview,
            });
        }
        spans
    }
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    let mut out: String = value.chars().take(max_chars).collect();
    out.push('…');
    out
}

// ---------------------------------------------------------------------------
// URL builder helper
// ---------------------------------------------------------------------------

/// Interpolates `base_url` and every enabled query param, then merges the
/// params into the URL query. Existing query parameters in `base_url` are
/// never clobbered: a param whose key is already present in the base query is
/// skipped (first enabled occurrence wins).
///
/// # Errors
/// - [`ApiError::Variable`] on template depth/size violations.
/// - [`ApiError::Validation`] when the interpolated URL does not parse.
pub(crate) fn parse_request_url(raw: &str) -> std::result::Result<Url, url::ParseError> {
    let trimmed = raw.trim();
    let parsed_err = match Url::parse(trimmed) {
        Ok(url) if url.host_str().is_some() || !url.cannot_be_a_base() || trimmed.contains("://") => {
            return Ok(url);
        }
        Ok(_) => url::ParseError::RelativeUrlWithoutBase,
        Err(e) => e,
    };
    if parsed_err != url::ParseError::RelativeUrlWithoutBase
        || trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains("://")
        || trimmed.contains("{{")
        || trimmed.contains("}}")
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(parsed_err);
    }

    let authority = trimmed.split(['/', '?', '#']).next().unwrap_or("");
    let host_part = match authority.rsplit_once(':') {
        Some((h, port))
            if !authority.starts_with('[')
                && !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            h
        }
        Some((h, port))
            if authority.starts_with('[')
                && h.ends_with(']')
                && !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            h
        }
        _ => authority,
    };

    let is_loopback = host_part.eq_ignore_ascii_case("localhost")
        || host_part == "[::1]"
        || host_part
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback());
    if is_loopback {
        return Url::parse(&format!("http://{trimmed}")).map_err(|_| parsed_err);
    }

    let is_dotted_host = host_part.contains('.')
        && !host_part.starts_with('.')
        && !host_part.ends_with('.')
        && host_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if is_dotted_host {
        return Url::parse(&format!("https://{trimmed}")).map_err(|_| parsed_err);
    }

    Err(parsed_err)
}

pub(crate) fn normalize_request_url(raw: &str) -> std::result::Result<(String, Url), url::ParseError> {
    let trimmed = raw.trim();
    let parsed = parse_request_url(trimmed)?;
    let normalized = if !trimmed.contains("://")
        && matches!(parsed.scheme(), "http" | "https")
        && !trimmed
            .get(..parsed.scheme().len() + 1)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(&format!("{}:", parsed.scheme())))
    {
        format!("{}://{trimmed}", parsed.scheme())
    } else {
        trimmed.to_string()
    };
    Ok((normalized, parsed))
}

pub fn apply_url_with_params(
    base_url: &str,
    params: &[KeyValueRow],
    vars: &VariableContext,
) -> Result<String> {
    let expanded_base = vars.interpolate_bounded(base_url, MAX_HELPER_EXPANSION_BYTES)?;
    let mut url = parse_request_url(&expanded_base).map_err(|err| {
        ApiError::Validation(format!("invalid request URL '{expanded_base}': {err}"))
    })?;

    // Collect the interpolated, deduplicated candidates first so an empty
    // set never touches the query (which would append a bare `?`).
    let existing: HashSet<String> = url
        .query_pairs()
        .map(|(k, _)| k.into_owned())
        .collect();
    let mut candidates: Vec<(String, String)> = Vec::new();
    let mut added: HashSet<String> = HashSet::new();
    for row in params {
        if !row.enabled || row.is_file || row.key.trim().is_empty() {
            continue;
        }
        let key = vars
            .interpolate_bounded(&row.key, MAX_HELPER_EXPANSION_BYTES)?
            .trim()
            .to_string();
        if key.is_empty() || existing.contains(&key) || added.contains(&key) {
            continue;
        }
        let value = vars.interpolate_bounded(&row.value, MAX_HELPER_EXPANSION_BYTES)?;
        added.insert(key.clone());
        candidates.push((key, value));
    }
    if !candidates.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (key, value) in &candidates {
            pairs.append_pair(key, value);
        }
    }
    Ok(url.to_string())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use qdx_core::redact_secrets;

    fn ctx() -> VariableContext {
        VariableContext::new()
            .with_local([("mode", "local-val")])
            .with_iteration_data([("color", "data-red"), ("mode", "data-mode")])
            .with_environment([
                ("color", "env-blue"),
                ("host", "api.example.com"),
                ("a", "{{b}}"),
                ("b", "deep"),
            ])
            .with_collection([("color", "col-green")])
            .with_globals([("color", "global-purple"), ("region", "eu-west-1")])
            .with_secret_keys(["api_token"])
    }

    #[test]
    fn five_tier_precedence_local_to_globals() {
        let c = ctx();
        // local wins over everything.
        assert_eq!(c.lookup("mode").unwrap().0, "local-val");
        // Without local, iteration data beats environment.
        let mut c2 = c.clone();
        c2.local.remove("mode");
        assert_eq!(c2.lookup("mode").unwrap().0, "data-mode");
        assert_eq!(c2.lookup("mode").unwrap().1, VariableScope::IterationData);
        // Iteration data beats environment.
        assert_eq!(c.lookup("color").unwrap().0, "data-red");
        let mut c3 = c.clone();
        c3.iteration_data.remove("color");
        assert_eq!(c3.lookup("color").unwrap().0, "env-blue");
        assert_eq!(c3.lookup("color").unwrap().1, VariableScope::Environment);
        // Environment beats collection.
        let mut c4 = c.clone();
        c4.iteration_data.remove("color");
        c4.environment.remove("color");
        assert_eq!(c4.lookup("color").unwrap().0, "col-green");
        assert_eq!(c4.lookup("color").unwrap().1, VariableScope::Collection);
        // Collection beats globals.
        let mut c5 = c4;
        c5.collection.remove("color");
        assert_eq!(c5.lookup("color").unwrap().0, "global-purple");
        assert_eq!(c5.lookup("color").unwrap().1, VariableScope::Globals);
        // Globals only.
        let mut c6 = c5;
        c6.globals.remove("color");
        assert!(c6.lookup("color").is_none());
    }

    #[test]
    fn dynamic_vars_resolve() {
        let c = ctx();
        assert!(Uuid::parse_str(&c.interpolate("{{ $guid }}").unwrap()).is_ok());
        assert!(Uuid::parse_str(&c.interpolate("{{$randomUUID}}").unwrap()).is_ok());
        assert!(Uuid::parse_str(&c.interpolate("{{ $uuid }}").unwrap()).is_ok());
        let ts = c.interpolate("{{ $timestamp }}").unwrap();
        assert!(ts.parse::<i64>().is_ok(), "timestamp '{ts}' not numeric");
        let iso = c.interpolate("{{ $isoTimestamp }}").unwrap();
        assert!(iso.ends_with('Z') && iso.len() >= 20, "bad ISO '{iso}'");
        let n = c.interpolate("{{ $randomInt }}").unwrap();
        assert!(n.parse::<u32>().is_ok_and(|v| v <= 1000));
        let b = c.interpolate("{{ $randomBoolean }}").unwrap();
        assert!(b == "true" || b == "false");
        assert!(c.interpolate("{{ $randomEmail }}").unwrap().contains('@'));
        assert!(!c.interpolate("{{ $randomUserName }}").unwrap().is_empty());
        assert!(c.interpolate("{{ $randomFullName }}").unwrap().contains(' '));
        assert!(!c.interpolate("{{ $randomFirstName }}").unwrap().is_empty());
        assert!(!c.interpolate("{{ $randomLastName }}").unwrap().is_empty());
        let ip = c.interpolate("{{ $randomIP }}").unwrap();
        assert_eq!(ip.split('.').count(), 4, "bad IP '{ip}'");
        assert!(c.interpolate("{{ $randomHexColor }}").unwrap().starts_with('#'));
        let alpha = c.interpolate("{{ $randomAlphaNumeric }}").unwrap();
        assert_eq!(alpha.len(), 10);
        assert!(alpha.chars().all(|ch| ch.is_ascii_alphanumeric()));
        assert!(!c.interpolate("{{ $randomLoremWord }}").unwrap().is_empty());
        assert!(c.interpolate("{{ $randomLoremSentence }}").unwrap().ends_with('.'));
        // Unknown dynamic names fall through to tiers / stay intact.
        assert_eq!(c.interpolate("{{ $nopeNotReal }}").unwrap(), "{{ $nopeNotReal }}");
    }

    #[test]
    fn interpolation_resolves_tiers_and_nested_templates() {
        let c = ctx();
        assert_eq!(c.interpolate("http://{{host}}/v1").unwrap(), "http://api.example.com/v1");
        assert_eq!(c.interpolate("{{ color }}").unwrap(), "data-red");
        // Nested: a -> b -> "deep".
        assert_eq!(c.interpolate("{{a}}").unwrap(), "deep");
        // Token with unresolved inner name stays intact.
        assert_eq!(c.interpolate("x{{missing}}y").unwrap(), "x{{missing}}y");
        // Unclosed marker kept verbatim.
        assert_eq!(c.interpolate("a{{oops").unwrap(), "a{{oops");
        // Empty and whitespace-only tokens stay intact.
        assert_eq!(c.interpolate("{{}}").unwrap(), "{{}}");
    }

    #[test]
    fn nesting_depth_limit_is_enforced() {
        let mut c = VariableContext::new();
        // A self-referential loop must terminate with an error, not hang.
        c.environment.insert("loop0".into(), "{{loop0}}".into());
        assert!(c.interpolate("{{loop0}}").is_err());

        // A chain deeper than MAX_TEMPLATE_DEPTH errors out.
        for i in 0..=MAX_TEMPLATE_DEPTH + 4 {
            let next = format!("{{{{chain{}}}}}", i + 1);
            c.environment.insert(format!("chain{i}"), next);
        }
        c.environment.insert(
            format!("chain{}", MAX_TEMPLATE_DEPTH + 5),
            "bottom".into(),
        );
        let err = c.interpolate("{{chain0}}").unwrap_err();
        assert!(err.to_string().contains("nesting"), "{err}");
        // A shallow chain still resolves.
        c.environment.insert("c1".into(), "{{c2}}".into());
        c.environment.insert("c2".into(), "{{c3}}".into());
        c.environment.insert("c3".into(), "ok".into());
        assert_eq!(c.interpolate("{{c1}}").unwrap(), "ok");
    }

    #[test]
    fn expansion_byte_cap_is_enforced() {
        let mut c = VariableContext::new();
        c.environment.insert("big".into(), "x".repeat(600_000));
        // Two copies exceed 1 MiB.
        assert!(c.interpolate("{{big}}{{big}}").is_err());
        // A single copy fits.
        assert_eq!(c.interpolate("{{big}}").unwrap().len(), 600_000);
        // Secret-sized values in helper expansion also trip the bound.
        let err = c.interpolate_bounded("{{big}}{{big}}", 100).unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");
    }

    #[test]
    fn inspect_template_masks_secret_previews() {
        let mut c = ctx();
        c.environment.insert("api_token".into(), "sk-live-999".into());
        c.globals.insert("plain".into(), "visible".into());

        let spans = c.inspect_template("Bearer {{api_token}} for {{plain}} and {{missing}}");
        assert_eq!(spans.len(), 3);
        assert_eq!(spans[0].key, "api_token");
        assert!(spans[0].is_secret);
        assert_eq!(spans[0].scope, VariableScope::Environment);
        assert_eq!(spans[0].resolved_preview, SECRET_MASK);
        assert!(!spans[0].resolved_preview.contains("sk-live-999"));

        assert_eq!(spans[1].key, "plain");
        assert!(!spans[1].is_secret);
        assert_eq!(spans[1].scope, VariableScope::Globals);
        assert_eq!(spans[1].resolved_preview, "visible");

        assert_eq!(spans[2].key, "missing");
        assert_eq!(spans[2].scope, VariableScope::Unresolved);
        assert!(!spans[2].is_secret);
        assert_eq!(spans[2].resolved_preview, "");

        // Dynamic tokens report the Dynamic scope and a real preview.
        let spans = c.inspect_template("{{ $randomInt }}");
        assert_eq!(spans[0].scope, VariableScope::Dynamic);
        assert!(!spans[0].is_secret);
        assert!(!spans[0].resolved_preview.is_empty());
    }

    #[test]
    fn secret_values_lists_all_tier_values_for_redaction() {
        let mut c = VariableContext::new()
            .with_environment([("api_token", "sk-live-999")])
            .with_globals([("db_password", "p4ssw0rd"), ("plain", "hello")])
            .with_secret_keys(["api_token", "db_password"]);
        let values = c.secret_values();
        assert_eq!(values, vec!["sk-live-999".to_string(), "p4ssw0rd".to_string()]);

        // Secret values are wiped from the public view: templates stay intact.
        let public = c.public_view();
        assert_eq!(
            public.interpolate("Bearer {{api_token}} / {{db_password}} / {{plain}}").unwrap(),
            "Bearer {{api_token}} / {{db_password}} / hello"
        );
        assert!(public.secret_values().is_empty());

        // redact_secrets round-trip through secret_values hides plaintext.
        c.add_secret_key("plain");
        let msg = c.interpolate("Bearer {{api_token}} with {{plain}}").unwrap();
        let values = c.secret_values();
        let refs: Vec<&str> = values.iter().map(String::as_str).collect();
        let redacted = redact_secrets(&msg, &refs);
        assert!(!redacted.contains("sk-live-999"));
        assert!(!redacted.contains("hello"));
    }

    #[test]
    fn apply_url_with_params_merges_without_clobbering() {
        let vars = VariableContext::new()
            .with_environment([("host", "api.example.com"), ("token", "t0k3n")])
            .with_secret_keys(["token"]);

        let params = vec![
            KeyValueRow::new("api_key", "{{token}}"),
            {
                let mut disabled = KeyValueRow::new("disabled", "nope");
                disabled.enabled = false;
                disabled
            },
            KeyValueRow::new("version", "2"),
            KeyValueRow::new("page", "1"),
        ];

        // Existing `page` param in the base URL is preserved, not duplicated.
        let url = apply_url_with_params(
            "https://{{host}}/v1/users?page=5",
            &params,
            &vars,
        )
        .unwrap();
        assert!(url.starts_with("https://api.example.com/v1/users?"), "{url}");
        assert!(url.contains("page=5"), "{url}");
        assert!(url.contains("api_key=t0k3n"), "{url}");
        assert!(url.contains("version=2"), "{url}");
        assert_eq!(url.matches("page=").count(), 1, "{url}");
        assert!(!url.contains("disabled"), "{url}");

        // No params at all: the URL must stay untouched (no bare `?`).
        assert_eq!(
            apply_url_with_params("https://api.example.com/v1", &[], &vars).unwrap(),
            "https://api.example.com/v1"
        );

        // Invalid base URL fails cleanly.
        assert!(apply_url_with_params("not a url at all", &[], &vars).is_err());
    }

    #[test]
    fn apply_url_with_params_defaults_scheme_for_schemeless_hosts() {
        let vars = VariableContext::new().with_environment([
            ("webfront_auth_url", "auth.example.com"),
            ("local_api", "localhost:8080"),
            ("ip_api", "127.0.0.1:3000"),
        ]);

        assert_eq!(
            apply_url_with_params("{{webfront_auth_url}}/api/jwt/public", &[], &vars).unwrap(),
            "https://auth.example.com/api/jwt/public"
        );
        assert_eq!(
            apply_url_with_params("{{local_api}}/health", &[], &vars).unwrap(),
            "http://localhost:8080/health"
        );
        assert_eq!(
            apply_url_with_params("{{ip_api}}/v1", &[], &vars).unwrap(),
            "http://127.0.0.1:3000/v1"
        );
        assert_eq!(
            apply_url_with_params("http://auth.example.com/plain", &[], &vars).unwrap(),
            "http://auth.example.com/plain"
        );
        assert_eq!(
            apply_url_with_params("https://auth.example.com/secure", &[], &vars).unwrap(),
            "https://auth.example.com/secure"
        );

        assert!(apply_url_with_params("/api/foo", &[], &vars).is_err());
        assert!(apply_url_with_params("{{missing}}/api", &[], &vars).is_err());
        assert!(apply_url_with_params("foo", &[], &vars).is_err());
        assert!(apply_url_with_params("not a url at all", &[], &vars).is_err());
    }
}
