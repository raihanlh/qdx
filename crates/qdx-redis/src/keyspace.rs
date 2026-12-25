//! The keyspace as qdx models it, and the text replies the driver has to parse. Everything in
//! here is pure: no connection, no clock.

use std::collections::BTreeMap;

use qdx_core::{ContainerKind, ContainerNode};

/// The container that names every key of the database.
pub const ALL_KEYS: &str = "*";

/// Keys a schema listing samples before it groups them into prefixes.
pub const SCHEMA_SAMPLE_KEYS: usize = 500;
/// Most distinct prefix containers a schema listing reports.
pub const MAX_CONTAINERS: usize = 200;
/// Keys requested from the server by each `SCAN` step.
pub const SCAN_COUNT: usize = 500;
/// Most keys a listing walks with `SCAN` before it returns what it found.
pub const MAX_SCANNED_KEYS: usize = 200_000;
/// Most keys `describe_object` and `object_stats` look at.
pub const SAMPLE_KEYS: usize = 100;

/// Escapes the glob metacharacters of `literal`, so a container name is always matched as
/// itself and never as a pattern.
pub use qdx_core::redis_glob_escape as glob_escape;

/// The `SCAN ... MATCH` pattern that lists the keys of `container`.
///
/// `*` matches every key. Any other container is a prefix: `users` names the key `users`
/// itself and every key below it (`users:1`), so the pattern is the escaped prefix followed by
/// `*`. That is a little wider than the container (`users2` matches as well), which
/// [`key_belongs`] settles for each key.
#[must_use]
pub fn match_pattern(container: &str) -> String {
    if container == ALL_KEYS {
        ALL_KEYS.to_string()
    } else {
        format!("{}*", glob_escape(container))
    }
}

/// Whether `key` is one of `container`'s keys.
#[must_use]
pub fn key_belongs(key: &str, container: &str) -> bool {
    key_bytes_belong(key.as_bytes(), container)
}

/// [`key_belongs`] for a key as it came from the server, which need not be UTF-8.
#[must_use]
pub fn key_bytes_belong(key: &[u8], container: &str) -> bool {
    if container == ALL_KEYS {
        return true;
    }
    key == container.as_bytes()
        || key
            .strip_prefix(container.as_bytes())
            .is_some_and(|rest| rest.first() == Some(&b':'))
}

/// The container a key belongs to: the part before its first `:`, or the whole key when it
/// has none (such a key is a container of its own).
#[must_use]
pub fn key_prefix(key: &str) -> &str {
    key.split(':').next().unwrap_or(key)
}

/// Groups sampled keys into the containers qdx shows: `*` for the whole keyspace, then every
/// prefix by how many of the sampled keys it holds. A sample with no keys yields no container
/// at all. `total` is the database size, when it is known.
#[must_use]
pub fn containers_from_sample<'a>(
    keys: impl IntoIterator<Item = &'a str>,
    total: Option<u64>,
) -> Vec<ContainerNode> {
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut sampled = 0usize;
    for key in keys {
        *counts.entry(key_prefix(key)).or_insert(0) += 1;
        sampled += 1;
    }
    if sampled == 0 {
        return Vec::new();
    }

    let node = |name: &str, estimated_rows: Option<u64>| ContainerNode {
        name: name.to_string(),
        kind: ContainerKind::KeyPrefix,
        estimated_rows,
    };
    let mut prefixes: Vec<(&str, u64)> = counts.into_iter().collect();
    prefixes.sort_by(|(name_a, count_a), (name_b, count_b)| {
        count_b.cmp(count_a).then_with(|| name_a.cmp(name_b))
    });
    std::iter::once(node(ALL_KEYS, total))
        .chain(
            prefixes
                .into_iter()
                .take(MAX_CONTAINERS)
                .map(|(name, count)| node(name, Some(count))),
        )
        .collect()
}

/// One `field: value` line of an `INFO` reply, under the `# section` header above it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InfoLine<'a> {
    pub section: &'a str,
    pub field: &'a str,
    pub value: &'a str,
}

/// Parses an `INFO` reply. Header lines (`# Server`) set the section of the lines after them,
/// and every other non-empty line is split at its first `:`; a line without one is kept with an
/// empty value so that nothing of the reply is dropped.
#[must_use]
pub fn parse_info(text: &str) -> Vec<InfoLine<'_>> {
    let mut section = "";
    let mut lines = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('#') {
            section = header.trim();
            continue;
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        lines.push(InfoLine {
            section,
            field: field.trim(),
            value: value.trim(),
        });
    }
    lines
}

/// Database indices named by an `INFO keyspace` reply, ascending. The reply only lists
/// databases that hold keys.
#[must_use]
pub fn parse_keyspace(text: &str) -> Vec<u32> {
    let mut indices: Vec<u32> = parse_info(text)
        .into_iter()
        .filter_map(|line| line.field.strip_prefix("db")?.parse::<u32>().ok())
        .collect();
    indices.sort_unstable();
    indices.dedup();
    indices
}

/// The server kind and version read from an `INFO server` reply: `Valkey` when the server
/// reports a `valkey_version`, otherwise `Redis`.
#[must_use]
pub fn server_version(info_server: &str) -> Option<(&str, &str)> {
    let field = |name: &str| {
        parse_info(info_server)
            .into_iter()
            .find(|line| line.field == name && !line.value.is_empty())
            .map(|line| line.value)
    };
    if let Some(version) = field("valkey_version") {
        return Some(("Valkey", version));
    }
    field("redis_version").map(|version| ("Redis", version))
}

#[cfg(test)]
mod tests {
    use super::*;
    use qdx_core::ContainerKind;

    #[test]
    fn a_container_is_a_literal_prefix() {
        assert_eq!(glob_escape("users"), "users");
        assert_eq!(glob_escape("a*b?c"), r"a\*b\?c");
        assert_eq!(glob_escape("cache[0]"), r"cache\[0\]");
        assert_eq!(glob_escape(r"a\b"), r"a\\b");

        assert_eq!(match_pattern(ALL_KEYS), "*");
        assert_eq!(match_pattern("users"), "users*");
        // A name that is itself pattern syntax is matched literally.
        assert_eq!(match_pattern("user*"), r"user\**");
        // A nested prefix addresses the keys below it; a colon is not pattern syntax.
        assert_eq!(match_pattern("user:1"), "user:1*");
    }

    #[test]
    fn a_container_holds_the_key_of_its_own_name_and_everything_below_it() {
        assert!(key_belongs("users", "users"));
        assert!(key_belongs("users:1", "users"));
        assert!(key_belongs("users:1:profile", "users"));
        // ... but not a key that merely starts with the same characters.
        assert!(!key_belongs("users2", "users"));
        assert!(!key_belongs("user", "users"));
        assert!(!key_belongs("users", "user"));
        assert!(key_belongs("anything:at:all", ALL_KEYS));
        assert!(!key_belongs("user:1x", "user:1"));
        assert!(key_belongs("user:1:x", "user:1"));
        // Keys that are not UTF-8 are judged on their bytes.
        assert!(key_bytes_belong(b"users:\xff", "users"));
        assert!(!key_bytes_belong(b"users\x00", "users"));
    }

    #[test]
    fn keys_group_by_the_part_before_their_first_colon() {
        assert_eq!(key_prefix("users"), "users");
        assert_eq!(key_prefix("users:1:profile"), "users");
        assert_eq!(key_prefix(":leading"), "");
        assert_eq!(key_prefix(""), "");
    }

    #[test]
    fn sampled_keys_become_prefix_containers() {
        let containers = containers_from_sample(
            [
                "users:1",
                "users:2",
                "users:3",
                "orders:9",
                "orders:1",
                "session:a",
                "counter",
                "counter",
            ],
            Some(5_000),
        );
        let listed: Vec<(&str, Option<u64>)> = containers
            .iter()
            .map(|c| (c.name.as_str(), c.estimated_rows))
            .collect();
        assert_eq!(
            listed,
            vec![
                ("*", Some(5_000)),
                // By number of sampled keys, then by name.
                ("users", Some(3)),
                ("counter", Some(2)),
                ("orders", Some(2)),
                ("session", Some(1)),
            ]
        );
        assert!(
            containers
                .iter()
                .all(|c| c.kind == ContainerKind::KeyPrefix)
        );

        // A sample without keys yields no container at all, and the listing is capped.
        assert!(containers_from_sample(Vec::<&str>::new(), Some(0)).is_empty());
        assert!(containers_from_sample(Vec::<&str>::new(), None).is_empty());
        let many: Vec<String> = (0..(MAX_CONTAINERS + 10))
            .map(|i| format!("k{i}:x"))
            .collect();
        let containers = containers_from_sample(many.iter().map(String::as_str), None);
        assert_eq!(containers.len(), MAX_CONTAINERS + 1);
    }

    #[test]
    fn info_replies_parse_into_sections_and_fields() {
        let info = "# Server\r\nredis_version:7.2.6\r\nredis_git_sha1:00000000\r\n\r\n# Keyspace\r\ndb0:keys=3,expires=0,avg_ttl=0\r\n";
        let lines = parse_info(info);
        assert_eq!(
            lines
                .iter()
                .map(|l| (l.section, l.field, l.value))
                .collect::<Vec<_>>(),
            vec![
                ("Server", "redis_version", "7.2.6"),
                ("Server", "redis_git_sha1", "00000000"),
                ("Keyspace", "db0", "keys=3,expires=0,avg_ttl=0"),
            ]
        );
        // A line without a separator is kept rather than dropped.
        assert_eq!(
            parse_info("executable:/usr/bin/redis-server\nconfig_file:\nnovalue")
                .iter()
                .map(|l| (l.field, l.value))
                .collect::<Vec<_>>(),
            vec![
                ("executable", "/usr/bin/redis-server"),
                ("config_file", ""),
                ("novalue", ""),
            ]
        );

        assert_eq!(parse_keyspace(info), vec![0]);
        assert_eq!(
            parse_keyspace("# Keyspace\ndb15:keys=1\ndb2:keys=9,expires=1\ndb2:keys=10\n"),
            vec![2, 15]
        );
        assert!(parse_keyspace("# Keyspace\n").is_empty());

        assert_eq!(
            server_version(info).map(|(kind, version)| (kind, version.to_string())),
            Some(("Redis", "7.2.6".to_string()))
        );
        // A Valkey server is reported as such, whichever Redis version it also names.
        let valkey = "# Server\r\nredis_version:7.2.7\r\nvalkey_version:8.0.1\r\n";
        assert_eq!(server_version(valkey), Some(("Valkey", "8.0.1")));
        assert_eq!(server_version("# Server\r\n"), None);
        assert_eq!(server_version(""), None);
    }
}
