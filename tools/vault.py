#!/usr/bin/env python3
"""Encrypted source vault (plaintext bootstrap only).

All real project files live inside ``vault/source.enc`` (source tree) and
``vault/state.enc`` (mutable state JSON). Blobs are gzip-compressed tar
archives sealed with PyNaCl SecretBox (XSalsa20-Poly1305, 256-bit key).

The key is NEVER stored in this repository. It is supplied at runtime via the
``SOURCE_DECRYPT_KEY`` GitHub Actions secret, or locally via --key-file.

Usage:
  python tools/vault.py decrypt   --key-env SOURCE_DECRYPT_KEY --root .
  python tools/vault.py encrypt-source --key-file <key.txt> --root .
  python tools/vault.py encrypt-state  --key-file <key.txt> --root .
  python tools/vault.py check     --key-file <key.txt> --root .
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import sys
import tarfile
from pathlib import Path

from nacl.exceptions import CryptoError
from nacl.secret import SecretBox
from nacl.utils import random

MAGIC = b"YALAV1\x00"
NONCE_BYTES = 24
KEY_BYTES = 32
MANIFEST_NAME = "VAULT_MANIFEST.json"

SKIP_DIRS = {
    ".git", "vault", "__pycache__", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".venv", "venv", "node_modules",
}

# These files must stay readable for GitHub Actions to decrypt and run.
BOOTSTRAP_FILES = {
    ".gitignore",
    "tools/vault.py",
    "vault/README.md",
}
BOOTSTRAP_PREFIXES = (
    ".github/workflows/",
    ".github/actions/",
)

SENSITIVE_NAMES = {
    ".env",
    "oauth_tokens.json",
    "oauth_client_secret.json",
    "oauth_gsc_tokens.json",
}
SENSITIVE_PREFIXES = ("client_secret_",)


def load_key(args: argparse.Namespace) -> bytes:
    raw = None
    if args.key_file:
        raw = Path(args.key_file).read_text(encoding="ascii").strip()
    else:
        name = args.key_env or "SOURCE_DECRYPT_KEY"
        raw = os.environ.get(name, "").strip()
        if not raw:
            raise SystemExit(f"missing key: set {name} or pass --key-file")
    key = base64.b64decode(raw, validate=True)
    if len(key) != KEY_BYTES:
        raise SystemExit("vault key must be 32 random bytes (base64 encoded)")
    return key


def seal(raw: bytes, key: bytes) -> bytes:
    box = SecretBox(key)
    nonce = random(NONCE_BYTES)
    # SecretBox.encrypt already returns nonce + ciphertext.
    return MAGIC + box.encrypt(raw, nonce)


def unseal(blob: bytes, key: bytes) -> bytes:
    if not blob.startswith(MAGIC):
        raise RuntimeError("invalid vault blob header")
    body = blob[len(MAGIC):]
    nonce, ciphertext = body[:NONCE_BYTES], body[NONCE_BYTES:]
    if len(nonce) != NONCE_BYTES or not ciphertext:
        raise RuntimeError("truncated vault blob")
    try:
        return SecretBox(key).decrypt(ciphertext, nonce)
    except CryptoError as exc:
        raise RuntimeError("decryption failed: wrong key or corrupted blob") from exc


def is_bootstrap(rel: str) -> bool:
    return rel in BOOTSTRAP_FILES or rel.startswith(BOOTSTRAP_PREFIXES)


def is_sensitive(rel: str) -> bool:
    name = Path(rel).name
    return name in SENSITIVE_NAMES or name.startswith(SENSITIVE_PREFIXES) or name.endswith(".local")


def collect_files(root: Path, mode: str) -> list[str]:
    result: list[str] = []
    if mode == "state":
        state_dir = root / "state"
        if state_dir.is_dir():
            for path in sorted(state_dir.rglob("*")):
                if path.is_file():
                    rel = path.relative_to(root).as_posix()
                    if not is_sensitive(rel):
                        result.append(rel)
        return result

    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        parts = set(Path(rel_dir).parts) if rel_dir != "." else set()
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            rel = filename if rel_dir == "." else f"{rel_dir}/{filename}"
            if parts & SKIP_DIRS or is_bootstrap(rel) or is_sensitive(rel):
                continue
            result.append(rel)
    return sorted(result)


def build_archive(root: Path, rels: list[str]) -> bytes:
    manifest = {}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=9, format=tarfile.PAX_FORMAT) as tar:
        for rel in rels:
            data = (root / rel).read_bytes()
            manifest[rel] = hashlib.sha256(data).hexdigest()
            info = tarfile.TarInfo(rel)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(data))
        meta = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        info = tarfile.TarInfo(MANIFEST_NAME)
        info.size = len(meta)
        info.mtime = 0
        info.mode = 0o644
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        tar.addfile(info, io.BytesIO(meta))
    return buf.getvalue()


def read_archive(blob: bytes) -> dict[str, bytes]:
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
        members = tar.getmembers()
        manifest = None
        for member in members:
            if not member.isfile():
                raise RuntimeError(f"vault contains non-file entry: {member.name}")
            name = member.name
            if name.startswith("/") or ".." in Path(name).parts:
                raise RuntimeError(f"unsafe vault path: {name}")
        for member in members:
            if member.name == MANIFEST_NAME:
                fileobj = tar.extractfile(member)
                manifest = json.loads(fileobj.read().decode("utf-8"))
        if not isinstance(manifest, dict):
            raise RuntimeError("vault manifest missing")
        files = {}
        for rel, expected in manifest.items():
            if rel.startswith("/") or ".." in Path(rel).parts:
                raise RuntimeError(f"unsafe manifest path: {rel}")
            member = next((m for m in members if m.name == rel), None)
            if member is None:
                raise RuntimeError(f"vault missing file: {rel}")
            data = tar.extractfile(member).read()
            if hashlib.sha256(data).hexdigest() != expected:
                raise RuntimeError(f"vault checksum mismatch: {rel}")
            files[rel] = data
        return files


def write_files(root: Path, files: dict[str, bytes]) -> None:
    for rel, data in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def main() -> int:
    parser = argparse.ArgumentParser(description="Encrypted source vault")
    parser.add_argument("command", choices=("decrypt", "encrypt-source", "encrypt-state", "check"))
    parser.add_argument("--key-env", default="SOURCE_DECRYPT_KEY")
    parser.add_argument("--key-file")
    parser.add_argument("--root", default=".")
    parser.add_argument("--out")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    key = load_key(args)

    if args.command == "decrypt":
        for mode in ("source", "state"):
            path = root / "vault" / f"{mode}.enc"
            if not path.is_file():
                raise SystemExit(f"missing encrypted blob: {path}")
            files = read_archive(unseal(path.read_bytes(), key))
            write_files(root, files)
            print(f"restored {len(files)} files from {path.name}")
        return 0

    if args.command == "check":
        for mode in ("source", "state"):
            path = root / "vault" / f"{mode}.enc"
            files = read_archive(unseal(path.read_bytes(), key))
            missing = [rel for rel in files if not (root / rel).is_file()
                       or (root / rel).read_bytes() != files[rel]]
            if missing:
                raise SystemExit(f"{path.name} differs from working tree: {missing[:5]}")
            print(f"{path.name}: {len(files)} files match working tree")
        return 0

    mode = "state" if args.command == "encrypt-state" else "source"
    rels = collect_files(root, mode)
    out = Path(args.out) if args.out else root / "vault" / f"{mode}.enc"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(seal(build_archive(root, rels), key))
    print(f"encrypted {len(rels)} files -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
