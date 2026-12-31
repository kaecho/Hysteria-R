#!/usr/bin/env python3
"""Package a built Hysteria-R binary into a release archive.

Usage:
    python3 scripts/package_release.py \
        --version 0.4.0 \
        --target linux-x86_64 \
        --binary target/release/hysteria-r \
        --out-dir dist

The archive name is ``hysteria-r_<version>_<os>_<arch>.<tar.gz|zip>`` and the
target key matches the build matrix in ``.github/workflows/release.yml``.
The ``linux-*-musl`` targets ship statically linked binaries for distributions
whose glibc is older than the Ubuntu 24.04 build baseline (glibc 2.39); their
arch component carries a ``-musl`` suffix (``linux_x86_64-musl`` and
``linux_aarch64-musl``) so both Linux flavours can be published side by side.

Archives are deterministic: entries are sorted, mtimes come from
``SOURCE_DATE_EPOCH`` (default 0), uid/gid are zeroed and permissions are
normalised, so rebuilding the same commit produces identical archives.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import re
import stat
import sys
import tarfile
import time
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# target key -> (archive os, archive arch, archive extension, binary name)
TARGETS: dict[str, tuple[str, str, str, str]] = {
    "linux-x86_64": ("linux", "x86_64", "tar.gz", "hysteria-r"),
    "linux-x86_64-musl": ("linux", "x86_64-musl", "tar.gz", "hysteria-r"),
    "linux-aarch64": ("linux", "aarch64", "tar.gz", "hysteria-r"),
    "linux-aarch64-musl": ("linux", "aarch64-musl", "tar.gz", "hysteria-r"),
    "macos-x86_64": ("macos", "x86_64", "tar.gz", "hysteria-r"),
    "macos-aarch64": ("macos", "aarch64", "tar.gz", "hysteria-r"),
    "windows-x86_64": ("windows", "x86_64", "zip", "hysteria-r.exe"),
}

# Targets whose Linux binary must be statically linked (no ELF interpreter),
# checked by verify_release.py.
MUSL_TARGETS: frozenset[str] = frozenset(
    target for target in TARGETS if target.startswith("linux-") and target.endswith("-musl")
)

# Files shipped next to the binary in every archive, relative to the repo root.
EXTRA_FILES: tuple[str, ...] = (
    "README.md",
    "LICENSE.upstream.md",
    "examples/server.yaml",
    "examples/client.yaml",
)

VERSION_RE = re.compile(
    r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)

# ZIP timestamps cannot represent dates before 1980-01-01.
_ZIP_MIN_EPOCH = 315532800


def archive_name(version: str, target: str) -> str:
    """Return the release archive filename for *version* and *target*."""
    os_name, arch, ext, _binary = TARGETS[target]
    return f"hysteria-r_{version}_{os_name}_{arch}.{ext}"


def expected_members(target: str) -> tuple[str, ...]:
    """Return the archive members expected for *target*."""
    _os_name, _arch, _ext, binary = TARGETS[target]
    return (binary, *EXTRA_FILES)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def source_date_epoch() -> int:
    """Read SOURCE_DATE_EPOCH, defaulting to 0 for reproducible output."""
    raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if not raw:
        return 0
    try:
        value = int(raw)
    except ValueError:
        raise SystemExit(f"error: SOURCE_DATE_EPOCH must be an integer, got {raw!r}")
    if value < 0:
        raise SystemExit(f"error: SOURCE_DATE_EPOCH must be non-negative, got {value}")
    return value


def collect_entries(repo_root: Path, binary: Path, target: str) -> list[tuple[str, Path, int]]:
    """Return (archive name, source path, unix mode) entries for *target*."""
    _os_name, _arch, _ext, binary_name = TARGETS[target]
    entries: list[tuple[str, Path, int]] = [(binary_name, binary, 0o755)]
    for relative in EXTRA_FILES:
        source = repo_root / relative
        if not source.is_file():
            raise SystemExit(f"error: required release file is missing: {source}")
        entries.append((relative, source, 0o644))
    return entries


def write_tar_gz(out_path: Path, entries: list[tuple[str, Path, int]], epoch: int) -> None:
    with out_path.open("wb") as raw:
        # Pass an explicit mtime so the gzip header is reproducible too.
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=epoch) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as archive:
                for name, source, mode in entries:
                    info = archive.gettarinfo(str(source), arcname=name)
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mtime = epoch
                    info.mode = mode
                    with source.open("rb") as handle:
                        archive.addfile(info, handle)


def write_zip(out_path: Path, entries: list[tuple[str, Path, int]], epoch: int) -> None:
    stamp = time.gmtime(max(epoch, _ZIP_MIN_EPOCH))[:6]
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, source, mode in entries:
            info = zipfile.ZipInfo(name, date_time=stamp)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix, so the executable bit survives.
            info.external_attr = (stat.S_IFREG | mode) << 16
            archive.writestr(info, source.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def build_archive(
    version: str,
    target: str,
    binary: Path,
    out_dir: Path,
    repo_root: Path = REPO_ROOT,
) -> Path:
    """Create the release archive and return its path."""
    if target not in TARGETS:
        known = ", ".join(sorted(TARGETS))
        raise SystemExit(f"error: unknown target {target!r}; expected one of: {known}")
    if not VERSION_RE.match(version):
        raise SystemExit(f"error: invalid release version {version!r}")

    binary = binary.resolve()
    if not binary.is_file():
        raise SystemExit(f"error: binary not found: {binary}")
    if binary.stat().st_size == 0:
        raise SystemExit(f"error: binary is empty: {binary}")

    os_name, arch, ext, _binary_name = TARGETS[target]
    if ext == "tar.gz" and not os.access(binary, os.X_OK):
        raise SystemExit(f"error: binary is not executable: {binary}")

    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / archive_name(version, target)
    temp_path = out_path.with_name(out_path.name + ".tmp")

    epoch = source_date_epoch()
    entries = collect_entries(repo_root, binary, target)
    try:
        if ext == "tar.gz":
            write_tar_gz(temp_path, entries, epoch)
        else:
            write_zip(temp_path, entries, epoch)
        os.replace(temp_path, out_path)
    finally:
        if temp_path.exists():
            temp_path.unlink()

    digest = sha256_file(out_path)
    size = out_path.stat().st_size
    print(f"packaged {out_path} ({size} bytes, sha256 {digest})")
    print(f"target: {target} ({os_name}/{arch})")
    return out_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Package a Hysteria-R release archive.")
    parser.add_argument("--version", required=True, help="release version, e.g. 0.4.0")
    parser.add_argument("--target", required=True, choices=sorted(TARGETS), help="target key")
    parser.add_argument("--binary", required=True, type=Path, help="path to the built binary")
    parser.add_argument("--out-dir", type=Path, default=Path("dist"), help="output directory (default: dist)")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="repository root containing README.md, LICENSE.upstream.md and examples/",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    build_archive(
        version=args.version,
        target=args.target,
        binary=args.binary,
        out_dir=args.out_dir,
        repo_root=args.repo_root,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
