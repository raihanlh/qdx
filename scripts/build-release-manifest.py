#!/usr/bin/env python3
"""Build SHA256SUMS.txt, manifest.json, and optional Ed25519 manifest.json.sig.

Usage:
  ./scripts/build-release-manifest.py --print-pubkey-hex <private-or-public.pem>
  ./scripts/build-release-manifest.py \
      --version 0.2.0 \
      --repo raihanlh/qdx \
      --dist-dir dist \
      --output-dir dist \
      [--signing-key path/to/ed25519.pem]
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile

MANIFEST_SCHEMA_VERSION = 1


def derive_raw_pubkey_hex(pem_path: pathlib.Path) -> str:
    """Extract the raw 32-byte Ed25519 public key from a PEM key via OpenSSL SPKI DER."""
    proc = subprocess.run(
        ["openssl", "pkey", "-in", str(pem_path), "-pubout", "-outform", "DER"],
        check=True,
        capture_output=True,
    )
    der = proc.stdout
    # RFC 8410 Ed25519 SubjectPublicKeyInfo DER is always 44 bytes (12-byte header + 32-byte key).
    if len(der) != 44:
        raise RuntimeError(
            f"unexpected Ed25519 SPKI DER length {len(der)} (expected 44 bytes)"
        )
    return der[-32:].hex()


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sign_and_verify(manifest_path: pathlib.Path, sig_path: pathlib.Path, key_pem: pathlib.Path) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        raw_sig_path = pathlib.Path(tmp) / "manifest.sig.bin"
        pub_pem_path = pathlib.Path(tmp) / "pubkey.pem"

        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                str(key_pem),
                "-rawin",
                "-in",
                str(manifest_path),
                "-out",
                str(raw_sig_path),
            ],
            check=True,
        )
        raw_sig = raw_sig_path.read_bytes()
        if len(raw_sig) != 64:
            raise RuntimeError(f"unexpected Ed25519 signature length {len(raw_sig)} (expected 64)")

        subprocess.run(
            [
                "openssl",
                "pkey",
                "-in",
                str(key_pem),
                "-pubout",
                "-out",
                str(pub_pem_path),
            ],
            check=True,
        )
        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub_pem_path),
                "-rawin",
                "-in",
                str(manifest_path),
                "-sigfile",
                str(raw_sig_path),
            ],
            check=True,
        )
        sig_path.write_text(raw_sig.hex() + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--print-pubkey-hex", type=pathlib.Path)
    parser.add_argument("--version")
    parser.add_argument("--repo")
    parser.add_argument("--dist-dir", type=pathlib.Path)
    parser.add_argument("--output-dir", type=pathlib.Path)
    parser.add_argument("--signing-key", type=pathlib.Path)
    parser.add_argument("--pub-date")
    args = parser.parse_args()

    if args.print_pubkey_hex:
        print(derive_raw_pubkey_hex(args.print_pubkey_hex))
        return 0

    if not args.version or not args.repo or not args.dist_dir or not args.output_dir:
        parser.error("--version, --repo, --dist-dir, and --output-dir are required")

    version = args.version.lstrip("v")
    repo = args.repo.strip("/")
    tag = f"v{version}"
    pub_date = args.pub_date or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    dist_dir: pathlib.Path = args.dist_dir
    output_dir: pathlib.Path = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)

    artifacts: dict[str, dict[str, object]] = {}
    checksums: list[str] = []

    desktop_re = re.compile(
        rf"^qdx-v{re.escape(version)}-(?P<target>[a-z0-9_]+-[a-z0-9_-]+)\.zip$"
    )
    headless_re = re.compile(
        rf"^qdx-headless-v{re.escape(version)}-(?P<target>[a-z0-9_]+-[a-z0-9_-]+)\.zip$"
    )

    for archive in sorted(dist_dir.iterdir()):
        if not archive.is_file() or archive.suffix != ".zip":
            continue
        m_desktop = desktop_re.match(archive.name)
        m_headless = headless_re.match(archive.name)
        if m_desktop:
            key = f"{m_desktop.group('target')}:desktop"
        elif m_headless:
            key = f"{m_headless.group('target')}:headless"
        else:
            continue

        digest = sha256_file(archive)
        size = archive.stat().st_size
        checksums.append(f"{digest}  {archive.name}")
        artifacts[key] = {
            "filename": archive.name,
            "url": f"https://github.com/{repo}/releases/download/{tag}/{archive.name}",
            "sha256": digest,
            "size": size,
        }

    if not artifacts:
        print(f"error: no release zip archives found for v{version} in {dist_dir}", file=sys.stderr)
        return 1

    sums_path = output_dir / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(checksums) + "\n", encoding="utf-8")

    manifest = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "version": version,
        "pub_date": pub_date,
        "notes_url": f"https://github.com/{repo}/releases/tag/{tag}",
        "artifacts": dict(sorted(artifacts.items())),
    }
    manifest_path = output_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    if args.signing_key:
        sig_path = output_dir / "manifest.json.sig"
        sign_and_verify(manifest_path, sig_path, args.signing_key)
        print(f"Signed and verified {sig_path}")
    else:
        print("warning: --signing-key not provided; manifest.json.sig was not generated", file=sys.stderr)

    print(f"Wrote {sums_path} and {manifest_path} ({len(artifacts)} artifact(s)).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
