#!/usr/bin/env bash
set -euo pipefail

# Install qdx on macOS or Linux from GitHub Releases, verifying SHA-256 against manifest.json.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/raihanlh/qdx/main/scripts/install.sh | bash
#   ./scripts/install.sh [--version v0.2.0] [--headless] [--dir ~/.local/bin]

REPO="${QDX_RELEASE_REPO:-raihanlh/qdx}"
VERSION=""
FLAVOR="desktop"
INSTALL_DIR="${QDX_INSTALL_DIR:-${HOME}/.local/bin}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      VERSION="${2:-}"
      shift 2
      ;;
    --headless)
      FLAVOR="headless"
      shift
      ;;
    --dir)
      INSTALL_DIR="${2:-}"
      shift 2
      ;;
    -h|--help)
      sed -n '4,8p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "error: unknown argument '$1'" >&2
      exit 2
      ;;
  esac
done

OS="$(uname -s)"
ARCH="$(uname -m)"
case "${OS}:${ARCH}" in
  Darwin:arm64)  TARGET="aarch64-apple-darwin" ;;
  Darwin:x86_64) TARGET="x86_64-apple-darwin" ;;
  Linux:x86_64)  TARGET="x86_64-unknown-linux-gnu" ;;
  Linux:aarch64|Linux:arm64)
    TARGET="aarch64-unknown-linux-gnu"
    FLAVOR="headless"
    ;;
  *)
    echo "error: unsupported platform ${OS}/${ARCH}" >&2
    exit 1
    ;;
esac

ARTIFACT_KEY="${TARGET}:${FLAVOR}"
if [[ -n "${VERSION}" ]]; then
  TAG="v${VERSION#v}"
  MANIFEST_URL="https://github.com/${REPO}/releases/download/${TAG}/manifest.json"
else
  MANIFEST_URL="https://github.com/${REPO}/releases/latest/download/manifest.json"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

MANIFEST_PATH="${TMP_DIR}/manifest.json"
echo "Fetching release manifest from ${MANIFEST_URL}..."
curl --proto '=https' --tlsv1.2 -fsSL "${MANIFEST_URL}" -o "${MANIFEST_PATH}"

read -r ASSET_URL EXPECTED_SHA ASSET_NAME < <(python3 - "${MANIFEST_PATH}" "${ARTIFACT_KEY}" <<'PY'
import json
import sys

manifest_path, key = sys.argv[1], sys.argv[2]
data = json.load(open(manifest_path, encoding="utf-8"))
artifact = data.get("artifacts", {}).get(key)
if not artifact:
    raise SystemExit(f"error: no prebuilt artifact for '{key}' in release v{data.get('version', '?')}")
print(artifact["url"], artifact["sha256"], artifact["filename"])
PY
)

ZIP_PATH="${TMP_DIR}/${ASSET_NAME}"
echo "Downloading ${ASSET_NAME}..."
curl --proto '=https' --tlsv1.2 -fsSL "${ASSET_URL}" -o "${ZIP_PATH}"

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${ZIP_PATH}" | awk '{print $1}')"
else
  ACTUAL_SHA="$(shasum -a 256 "${ZIP_PATH}" | awk '{print $1}')"
fi

if [[ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]]; then
  echo "error: SHA-256 mismatch (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})" >&2
  exit 1
fi

EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "${EXTRACT_DIR}" "${INSTALL_DIR}"
unzip -q "${ZIP_PATH}" qdx -d "${EXTRACT_DIR}"
chmod 0755 "${EXTRACT_DIR}/qdx"
mv -f "${EXTRACT_DIR}/qdx" "${INSTALL_DIR}/qdx"

echo "Installed qdx to ${INSTALL_DIR}/qdx"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Add ${INSTALL_DIR} to your PATH to run 'qdx' from anywhere." ;;
esac
