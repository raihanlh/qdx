#!/usr/bin/env bash
set -euo pipefail

# Build/install qdx locally and sign it with a stable code-signing identity on macOS
# so the login Keychain ACL survives rebuilds without re-prompting.
#
# Usage:
#   ./scripts/install-local.sh [--sign-only] [-- <extra cargo install args>]
#
# Environment variables:
#   QDX_CODESIGN_IDENTITY    Signing identity name (default: qdx-local)
#   QDX_CODESIGN_IDENTIFIER  Code-signing identifier (default: com.qdx.app)
#   QDX_BIN_PATH             Override binary path to sign

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

SIGN_ONLY=false
CARGO_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --sign-only)
      SIGN_ONLY=true
      shift
      ;;
    -h|--help)
      sed -n '4,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    --)
      shift
      CARGO_ARGS+=("$@")
      break
      ;;
    *)
      CARGO_ARGS+=("$1")
      shift
      ;;
  esac
done

INSTALL_ROOT="${CARGO_HOME:-${HOME}/.cargo}"
for ((i = 0; i < ${#CARGO_ARGS[@]}; i++)); do
  case "${CARGO_ARGS[$i]}" in
    --root)
      if ((i + 1 < ${#CARGO_ARGS[@]})); then
        INSTALL_ROOT="${CARGO_ARGS[$((i + 1))]}"
      fi
      ;;
    --root=*)
      INSTALL_ROOT="${CARGO_ARGS[$i]#--root=}"
      ;;
  esac
done

BIN_PATH="${QDX_BIN_PATH:-${INSTALL_ROOT}/bin/qdx}"
IDENTITY="${QDX_CODESIGN_IDENTITY:-qdx-local}"
IDENTIFIER="${QDX_CODESIGN_IDENTIFIER:-com.qdx.app}"

if [[ "${SIGN_ONLY}" == false ]]; then
  if ((${#CARGO_ARGS[@]} > 0)); then
    cargo install --path "${REPO_ROOT}/crates/qdx" --locked --force "${CARGO_ARGS[@]}"
  else
    cargo install --path "${REPO_ROOT}/crates/qdx" --locked --force
  fi
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Skipping macOS code signing on $(uname -s)."
  exit 0
fi

if [[ ! -x "${BIN_PATH}" ]]; then
  echo "error: binary not found or not executable: ${BIN_PATH}" >&2
  exit 1
fi

if ! security find-identity -v -p codesigning 2>/dev/null | grep -Fq "\"${IDENTITY}\""; then
  cat >&2 <<EOF
error: valid code-signing identity "${IDENTITY}" not found.

Create a local self-signed certificate once in Keychain Access:
  1. Open Keychain Access -> Certificate Assistant -> Create a Certificate...
  2. Name:             ${IDENTITY}
  3. Identity Type:    Self Signed Root
  4. Certificate Type: Code Signing
  5. After creating it, double-click "${IDENTITY}" in the login keychain,
     expand Trust, and set Code Signing to "Always Trust".

Then re-run:
  ${0} --sign-only

To use a different identity (e.g. an Apple Developer ID certificate later):
  QDX_CODESIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" ${0}
EOF
  exit 1
fi

SIGN_ARGS=(--force --sign "${IDENTITY}" --identifier "${IDENTIFIER}")
if [[ "${IDENTITY}" == "Developer ID Application:"* ]]; then
  SIGN_ARGS+=(--options runtime)
fi

codesign "${SIGN_ARGS[@]}" "${BIN_PATH}"
codesign --verify --strict "${BIN_PATH}"

echo "Signed ${BIN_PATH} with \"${IDENTITY}\" (identifier: ${IDENTIFIER})."
codesign -dv "${BIN_PATH}" 2>&1 | grep -E '^(Identifier|Authority|TeamIdentifier|Signature|flags)=' || true
