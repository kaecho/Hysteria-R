#!/usr/bin/env python3
"""Verify a directory of Hysteria-R release artifacts.

Usage:
    python3 scripts/verify_release.py --dir dist --version 0.3.0
    python3 scripts/verify_release.py --dir dist --version 0.3.0 --run-native
    python3 scripts/verify_release.py --dir dist --version 0.3.0 --target linux-x86_64

Checks performed:
  * ``SHA256SUMS`` exists, matches every artifact and lists only the artifacts
    that are expected for the requested targets,
  * every expected target archive exists and no unexpected files are present,
  * each archive contains the binary, README, license and example profiles,
    with a non-empty executable binary and no unsafe member paths,
  * with ``--run-native``, the archive for the current host platform is
    unpacked and ``hysteria-r version`` reports the expected version.
"""

from __future__ import annotations

import argparse
import platform
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from package_release import TARGETS, VERSION_RE, archive_name, expected_members  # noqa: E402
from release_checksums import CHECKSUM_FILE, artifact_files, verify_checksums  # noqa: E402

_HOST_TARGETS = {
    ("Linux", "x86_64"): "linux-x86_64",
    ("Linux", "aarch64"): "linux-aarch64",
    ("Darwin", "x86_64"): "macos-x86_64",
    ("Darwin", "arm64"): "macos-aarch64",
    ("Windows", "AMD64"): "windows-x86_64",
}


def host_target() -> str | None:
    """Return the release target key matching the current host, if any."""
    return _HOST_TARGETS.get((platform.system(), platform.machine()))


def _safe_name(name: str) -> bool:
    if not name or name.startswith("/") or "\\" in name:
        return False
    return ".." not in Path(name).parts


def _inspect_tar(path: Path, expected: tuple[str, ...]) -> list[str]:
    errors: list[str] = []
    with tarfile.open(path, "r:gz") as archive:
        members = archive.getmembers()
        names = [member.name for member in members]
        for member in members:
            if not _safe_name(member.name):
                errors.append(f"unsafe archive member path: {member.name!r}")
            if not member.isfile():
                errors.append(f"archive member is not a regular file: {member.name!r}")
        by_name = {member.name: member for member in members}
        for name in expected:
            member = by_name.get(name)
            if member is None:
                errors.append(f"missing archive member: {name}")
                continue
            handle = archive.extractfile(member)
            data = handle.read() if handle is not None else b""
            if not data:
                errors.append(f"archive member is empty: {name}")
            if name == expected[0] and not (member.mode & 0o111):
                errors.append(f"binary is not executable in archive: {name} (mode {member.mode:o})")
    _check_extra(names, expected, errors)
    return errors


def _inspect_zip(path: Path, expected: tuple[str, ...]) -> list[str]:
    errors: list[str] = []
    with zipfile.ZipFile(path) as archive:
        bad = archive.testzip()
        if bad is not None:
            errors.append(f"corrupt zip entry: {bad}")
        infos = archive.infolist()
        names = [info.filename for info in infos]
        for info in infos:
            if not _safe_name(info.filename):
                errors.append(f"unsafe archive member path: {info.filename!r}")
            if info.is_dir():
                errors.append(f"unexpected directory entry in archive: {info.filename!r}")
        by_name = {info.filename: info for info in infos}
        for name in expected:
            info = by_name.get(name)
            if info is None:
                errors.append(f"missing archive member: {name}")
                continue
            data = archive.read(info)
            if not data:
                errors.append(f"archive member is empty: {name}")
            if name == expected[0] and not ((info.external_attr >> 16) & 0o111):
                errors.append(f"binary is not marked executable in archive: {name}")
    _check_extra(names, expected, errors)
    return errors


def _check_extra(names: list[str], expected: tuple[str, ...], errors: list[str]) -> None:
    expected_set = set(expected)
    seen: set[str] = set()
    for name in names:
        if name in seen:
            errors.append(f"duplicate archive member: {name}")
        seen.add(name)
        if name not in expected_set:
            errors.append(f"unexpected archive member: {name}")


def check_archive(path: Path, version: str, target: str) -> list[str]:
    """Validate one release archive and return a list of problems."""
    _os_name, _arch, ext, _binary = TARGETS[target]
    if not path.is_file():
        return [f"missing archive: {path.name}"]
    expected = expected_members(target)
    try:
        if ext == "tar.gz":
            return _inspect_tar(path, expected)
        return _inspect_zip(path, expected)
    except (OSError, tarfile.TarError, zipfile.BadZipFile) as error:
        return [f"cannot read archive {path.name}: {error}"]


def run_native_smoke_test(dist_dir: Path, version: str, targets: list[str]) -> None:
    """Extract the host archive and check ``hysteria-r version``."""
    target = host_target()
    if target is None:
        print("native smoke test: host platform is not a release target; skipping")
        return
    if target not in targets:
        print(f"native smoke test: {target} is not among the verified targets; skipping")
        return
    archive_path = dist_dir / archive_name(version, target)
    _os_name, _arch, ext, binary_name = TARGETS[target]
    if ext == "tar.gz":
        with tarfile.open(archive_path, "r:gz") as archive:
            data = archive.extractfile(binary_name).read()  # type: ignore[union-attr]
    else:
        with zipfile.ZipFile(archive_path) as archive:
            data = archive.read(binary_name)

    expected_output = f"hysteria-r {version}"
    with tempfile.TemporaryDirectory(prefix="hysteria-r-smoke-") as temp_dir:
        binary = Path(temp_dir) / binary_name
        binary.write_bytes(data)
        binary.chmod(0o755)
        try:
            result = subprocess.run(
                [str(binary), "version"],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        except OSError as error:
            raise SystemExit(f"error: cannot execute native binary: {error}")
    output = result.stdout.strip()
    if result.returncode != 0 or output != expected_output:
        raise SystemExit(
            f"error: native smoke test failed for {target}: exit={result.returncode} "
            f"stdout={output!r} stderr={result.stderr.strip()!r} "
            f"expected={expected_output!r}"
        )
    print(f"native smoke test passed for {target}: {output}")


def verify_release(
    dist_dir: Path,
    version: str,
    targets: list[str],
    run_native: bool = False,
) -> None:
    if not VERSION_RE.match(version):
        raise SystemExit(f"error: invalid release version {version!r}")
    if not targets:
        raise SystemExit("error: at least one target is required")
    unknown = [target for target in targets if target not in TARGETS]
    if unknown:
        raise SystemExit(f"error: unknown target(s): {', '.join(unknown)}")

    checksum_entries = verify_checksums(dist_dir)

    expected = {archive_name(version, target): target for target in targets}
    actual = {path.name for path in artifact_files(dist_dir)}
    errors: list[str] = []
    for name in sorted(set(expected) - actual):
        errors.append(f"missing expected archive: {name}")
    for name in sorted(actual - set(expected)):
        errors.append(f"unexpected artifact in {dist_dir}: {name}")

    rows: list[tuple[str, str, int, str]] = []
    for name, target in sorted(expected.items()):
        path = dist_dir / name
        if not path.is_file():
            continue
        problems = check_archive(path, version, target)
        for problem in problems:
            errors.append(f"{name}: {problem}")
        digest = next((d for d, n, _size in checksum_entries if n == name), "")
        rows.append((target, name, path.stat().st_size, digest[:12]))

    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        raise SystemExit(f"error: release verification failed with {len(errors)} problem(s)")

    print(f"verified release {version} in {dist_dir}:")
    for target, name, size, digest_prefix in rows:
        print(f"  {target:<15} {name:<48} {size:>10} bytes  sha256 {digest_prefix}...")

    if run_native:
        run_native_smoke_test(dist_dir, version, targets)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Verify Hysteria-R release artifacts.")
    parser.add_argument("--dir", type=Path, default=Path("dist"), help="artifact directory (default: dist)")
    parser.add_argument("--version", required=True, help="expected release version, e.g. 0.3.0")
    parser.add_argument(
        "--target",
        action="append",
        choices=sorted(TARGETS),
        dest="targets",
        help="target key to expect (repeatable; default: all targets)",
    )
    parser.add_argument(
        "--run-native",
        action="store_true",
        help="unpack the host archive and run 'hysteria-r version'",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    targets = args.targets if args.targets else list(TARGETS)
    verify_release(args.dir, args.version, targets, run_native=args.run_native)
    return 0


if __name__ == "__main__":
    sys.exit(main())
