#!/usr/bin/env python3
"""Generate or verify SHA256SUMS for Hysteria-R release artifacts.

Usage:
    python3 scripts/release_checksums.py generate --dir dist
    python3 scripts/release_checksums.py verify --dir dist

``generate`` writes ``SHA256SUMS`` in the standard ``sha256sum`` format
(``<hex>  <filename>``, sorted by filename). ``verify`` checks that every
listed file exists with the recorded digest and that no release artifact in
the directory is left unlisted.

Every file in the artifact directory is covered, so adding release targets
(for example the static ``linux-*-musl`` archives) automatically extends
``SHA256SUMS`` without changing this script.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

CHECKSUM_FILE = "SHA256SUMS"
_LINE_RE = re.compile(r"^([0-9a-fA-F]{64}) [ *](.+)$")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def artifact_files(dist_dir: Path) -> list[Path]:
    """Return the release files in *dist_dir* that belong in SHA256SUMS."""
    if not dist_dir.is_dir():
        raise SystemExit(f"error: directory not found: {dist_dir}")
    files = [
        path
        for path in dist_dir.iterdir()
        if path.is_file() and path.name != CHECKSUM_FILE and not path.name.startswith(".")
    ]
    return sorted(files, key=lambda path: path.name)


def generate_checksums(dist_dir: Path) -> Path:
    files = artifact_files(dist_dir)
    if not files:
        raise SystemExit(f"error: no release artifacts found in {dist_dir}")
    lines = [f"{sha256_file(path)}  {path.name}" for path in files]
    checksum_path = dist_dir / CHECKSUM_FILE
    temp_path = checksum_path.with_name(checksum_path.name + ".tmp")
    temp_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    temp_path.replace(checksum_path)
    print(f"wrote {checksum_path} with {len(files)} entries")
    for line in lines:
        print(f"  {line}")
    return checksum_path


def parse_checksums(checksum_path: Path) -> list[tuple[str, str]]:
    """Parse SHA256SUMS into (digest, filename) pairs, rejecting malformed lines."""
    entries: list[tuple[str, str]] = []
    seen: set[str] = set()
    for number, raw in enumerate(checksum_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        match = _LINE_RE.match(line)
        if not match:
            raise SystemExit(f"error: malformed line {number} in {checksum_path}: {raw!r}")
        digest, name = match.group(1).lower(), match.group(2)
        if name != Path(name).name or name in {".", ".."}:
            raise SystemExit(f"error: invalid filename in {checksum_path} line {number}: {name!r}")
        if name in seen:
            raise SystemExit(f"error: duplicate entry for {name!r} in {checksum_path}")
        seen.add(name)
        entries.append((digest, name))
    if not entries:
        raise SystemExit(f"error: {checksum_path} contains no checksum entries")
    return entries


def verify_checksums(dist_dir: Path) -> list[tuple[str, str, int]]:
    """Verify SHA256SUMS in *dist_dir*; return (digest, filename, size) on success."""
    checksum_path = dist_dir / CHECKSUM_FILE
    if not checksum_path.is_file():
        raise SystemExit(f"error: checksum file not found: {checksum_path}")

    entries = parse_checksums(checksum_path)
    errors: list[str] = []
    verified: list[tuple[str, str, int]] = []
    listed = set()
    for digest, name in entries:
        listed.add(name)
        path = dist_dir / name
        if not path.is_file():
            errors.append(f"missing file listed in {CHECKSUM_FILE}: {name}")
            continue
        actual = sha256_file(path)
        if actual != digest:
            errors.append(f"checksum mismatch for {name}: expected {digest}, got {actual}")
            continue
        verified.append((digest, name, path.stat().st_size))

    unlisted = [path.name for path in artifact_files(dist_dir) if path.name not in listed]
    for name in unlisted:
        errors.append(f"file present in {dist_dir} but not listed in {CHECKSUM_FILE}: {name}")

    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        raise SystemExit(f"error: checksum verification failed with {len(errors)} problem(s)")
    print(f"verified {len(verified)} checksum(s) in {checksum_path}")
    return verified


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate or verify Hysteria-R SHA256SUMS.")
    parser.add_argument("command", choices=("generate", "verify"), help="action to perform")
    parser.add_argument("--dir", type=Path, default=Path("dist"), help="artifact directory (default: dist)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.command == "generate":
        generate_checksums(args.dir)
    else:
        verify_checksums(args.dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
