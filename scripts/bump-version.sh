#!/usr/bin/env bash
set -euo pipefail

# Bump the workspace version in Cargo.toml and .release-please-manifest.json,
# then refresh Cargo.lock offline.
#
# Usage:
#   ./scripts/bump-version.sh <X.Y.Z[-prerelease]>

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <X.Y.Z[-prerelease]>" >&2
  exit 2
fi

VERSION="${1#v}"
if [[ ! "${VERSION}" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]]; then
  echo "error: invalid SemVer version '${1}'" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

python3 - "${REPO_ROOT}" "${VERSION}" <<'PY'
import json
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
version = sys.argv[2]

cargo_toml = root / "Cargo.toml"
text = cargo_toml.read_text(encoding="utf-8")
updated, count = re.subn(
    r'(\[workspace\.package\][\s\S]*?^version\s*=\s*")[^"]+(")',
    rf'\g<1>{version}\g<2>',
    text,
    count=1,
    flags=re.MULTILINE,
)
if count != 1:
    raise SystemExit("error: could not find [workspace.package].version in Cargo.toml")
cargo_toml.write_text(updated, encoding="utf-8")

manifest = root / ".release-please-manifest.json"
data = json.loads(manifest.read_text(encoding="utf-8"))
data["."] = version
manifest.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
PY

(cd "${REPO_ROOT}" && cargo metadata --offline --format-version 1 >/dev/null)

echo "Bumped qdx workspace version to ${VERSION}."
echo "Next steps:"
echo "  git add Cargo.toml Cargo.lock .release-please-manifest.json"
echo "  git commit -m \"chore(release): v${VERSION}\""
echo "  git tag -s v${VERSION} -m \"qdx v${VERSION}\""
echo "  git push origin main --tags"
