use std::borrow::Cow;

use gpui_kit::assets::AllAssets;
use gpui_kit::{AssetSource, Result, SharedString};

/// Combined asset source serving embedded driver SVG logos and the full Lucide icon catalog.
#[derive(Clone, Copy, Debug, Default)]
pub struct QdxAssets;

const DRIVER_SVGS: &[(&str, &[u8])] = &[
    (
        "drivers/postgres.svg",
        include_bytes!("../assets/drivers/postgres.svg"),
    ),
    (
        "drivers/mongodb.svg",
        include_bytes!("../assets/drivers/mongodb.svg"),
    ),
    (
        "drivers/sqlite.svg",
        include_bytes!("../assets/drivers/sqlite.svg"),
    ),
    (
        "drivers/mysql.svg",
        include_bytes!("../assets/drivers/mysql.svg"),
    ),
    (
        "drivers/mariadb.svg",
        include_bytes!("../assets/drivers/mariadb.svg"),
    ),
    (
        "drivers/redis.svg",
        include_bytes!("../assets/drivers/redis.svg"),
    ),
    (
        "drivers/clickhouse.svg",
        include_bytes!("../assets/drivers/clickhouse.svg"),
    ),
    (
        "drivers/duckdb.svg",
        include_bytes!("../assets/drivers/duckdb.svg"),
    ),
];

impl AssetSource for QdxAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if path.is_empty() {
            return Ok(None);
        }
        if let Some((_, bytes)) = DRIVER_SVGS.iter().find(|(p, _)| *p == path) {
            return Ok(Some(Cow::Borrowed(bytes)));
        }
        AllAssets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut out: Vec<SharedString> = DRIVER_SVGS
            .iter()
            .filter(|&&(p, _)| p.starts_with(path))
            .map(|&(p, _)| SharedString::from(p))
            .collect();
        out.extend(AllAssets.list(path)?);
        Ok(out)
    }
}
