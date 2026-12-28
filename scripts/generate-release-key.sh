#!/usr/bin/env bash
set -euo pipefail

# Generate an Ed25519 release-signing keypair using OpenSSL.
#
# Usage:
#   ./scripts/generate-release-key.sh [output_private_pem_path]
#
# Default output: ./qdx-release-signing.pem (mode 0600).
# Prints the raw 64-character hex public key compatible with `ring::signature::ED25519`.

OUT_PEM="${1:-./qdx-release-signing.pem}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -e "${OUT_PEM}" ]]; then
  echo "error: refusing to overwrite existing file '${OUT_PEM}'" >&2
  exit 1
fi

umask 077
openssl genpkey -algorithm ED25519 -out "${OUT_PEM}"
chmod 600 "${OUT_PEM}"

PUBKEY_HEX="$(python3 "${SCRIPT_DIR}/build-release-manifest.py" --print-pubkey-hex "${OUT_PEM}")"

echo "Generated Ed25519 private key: ${OUT_PEM} (0600)"
echo "Public key (64 hex chars):     ${PUBKEY_HEX}"
echo ""
echo "GitHub Actions setup:"
echo "  1. Add secret   QDX_RELEASE_SIGNING_KEY = contents of ${OUT_PEM}"
echo "  2. Add variable QDX_RELEASE_PUBKEY_HEX  = ${PUBKEY_HEX}"
echo "  3. Optionally commit DEFAULT_RELEASE_PUBKEY_HEX in crates/qdx-core/src/updater.rs"
echo "  4. Keep ${OUT_PEM} offline and NEVER commit it to git."
