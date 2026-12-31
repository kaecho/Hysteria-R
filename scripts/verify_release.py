#!/usr/bin/env python3
"""Verify a directory of Hysteria-R release artifacts.

Usage:
    python3 scripts/verify_release.py --dir dist --version 0.4.0
    python3 scripts/verify_release.py --dir dist --version 0.4.0 --run-native
    python3 scripts/verify_release.py --dir dist --version 0.4.0 --target linux-x86_64

Checks performed:
  * ``SHA256SUMS`` exists, matches every artifact and lists only the artifacts
    that are expected for the requested targets,
  * every expected target archive exists and no unexpected files are present,
  * each archive contains the binary, README, license and example profiles,
    with a non-empty executable binary and no unsafe member paths,
  * each binary has the format, architecture and linkage implied by its target:
    ELF for Linux (glibc targets dynamically linked, ``*-musl`` targets
    statically linked without ``PT_INTERP``), Mach-O for macOS and PE for
    Windows,
  * with ``--run-native``, every archive that can run on the current host
    (the host's own Linux target plus its ``*-musl`` variant) is unpacked and
    ``hysteria-r version`` must report the expected version.
"""

from __future__ import annotations

import argparse
import platform
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from package_release import (  # noqa: E402
    MUSL_TARGETS,
    TARGETS,
    VERSION_RE,
    archive_name,
    expected_members,
)
from release_checksums import CHECKSUM_FILE, artifact_files, verify_checksums  # noqa: E402

_HOST_TARGETS = {
    ("Linux", "x86_64"): "linux-x86_64",
    ("Linux", "aarch64"): "linux-aarch64",
    ("Darwin", "x86_64"): "macos-x86_64",
    ("Darwin", "arm64"): "macos-aarch64",
    ("Windows", "AMD64"): "windows-x86_64",
}

# ELF e_machine values for the architectures we ship.
_ELF_MACHINES = {"x86_64": 62, "aarch64": 183}
# Mach-O cputype values (CPU_TYPE_X86_64 / CPU_TYPE_ARM64).
_MACHO_CPUS = {"x86_64": 0x01000007, "aarch64": 0x0100000C}
# PE COFF machine values.
_PE_MACHINES = {"x86_64": 0x8664}

_PT_LOAD = 1
_PT_INTERP = 3


def host_target() -> str | None:
    """Return the release target key matching the current host, if any."""
    return _HOST_TARGETS.get((platform.system(), platform.machine()))


def native_targets() -> list[str]:
    """Return the release targets whose binaries can run on this host."""
    target = host_target()
    if target is None:
        return []
    targets = [target]
    if target in ("linux-x86_64", "linux-aarch64"):
        targets.append(f"{target}-musl")
    return targets


def _safe_name(name: str) -> bool:
    if not name or name.startswith("/") or "\\" in name:
        return False
    return ".." not in Path(name).parts


def _check_elf(data: bytes, arch: str, require_static: bool) -> list[str]:
    errors: list[str] = []
    if len(data) < 64:
        return ["ELF binary is too short"]
    if data[:4] != b"\x7fELF":
        return ["binary is not an ELF executable"]
    if data[4] != 2:
        errors.append(f"ELF class {data[4]} is not 64-bit")
    if data[5] != 1:
        errors.append(f"ELF data encoding {data[5]} is not little-endian")
    if errors:
        return errors
    machine = struct.unpack_from("<H", data, 18)[0]
    expected = _ELF_MACHINES[arch]
    if machine != expected:
        errors.append(f"ELF machine {machine} does not match architecture {arch} (expected {expected})")
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize = struct.unpack_from("<H", data, 54)[0]
    phnum = struct.unpack_from("<H", data, 56)[0]
    if phnum == 0 or phentsize < 56:
        errors.append("ELF binary has no program headers")
        return errors
    if phoff + phnum * phentsize > len(data):
        errors.append("ELF program headers are truncated")
        return errors
    has_load = False
    has_interp = False
    for index in range(phnum):
        p_type = struct.unpack_from("<I", data, phoff + index * phentsize)[0]
        if p_type == _PT_LOAD:
            has_load = True
        elif p_type == _PT_INTERP:
            has_interp = True
    if not has_load:
        errors.append("ELF binary has no loadable segment")
    if require_static and has_interp:
        errors.append("musl binary is dynamically linked (PT_INTERP present)")
    if not require_static and not has_interp:
        errors.append("glibc binary is statically linked (missing PT_INTERP)")
    return errors


def _check_macho(data: bytes, arch: str) -> list[str]:
    expected = _MACHO_CPUS[arch]
    if len(data) < 8:
        return ["Mach-O binary is too short"]
    magic = data[:4]
    if magic == b"\xcf\xfa\xed\xfe":
        if len(data) < 32:
            return ["Mach-O binary is too short"]
        cpus = [struct.unpack_from("<I", data, 4)[0]]
    elif magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        fat64 = magic == b"\xca\xfe\xba\xbf"
        entry_size = 32 if fat64 else 20
        count = struct.unpack_from(">I", data, 4)[0]
        if count == 0 or count > 32 or len(data) < 8 + count * entry_size:
            return ["Mach-O universal binary header is invalid"]
        cpus = [struct.unpack_from(">I", data, 8 + index * entry_size)[0] for index in range(count)]
    else:
        return [f"binary is not a Mach-O executable (magic {magic.hex()})"]
    if expected not in cpus:
        found = ", ".join(f"0x{cpu:08x}" for cpu in cpus)
        return [f"Mach-O cputype(s) [{found}] do not include {arch} (expected 0x{expected:08x})"]
    return []


def _check_pe(data: bytes, arch: str) -> list[str]:
    if len(data) < 64 or data[:2] != b"MZ":
        return ["binary is not a PE executable (missing MZ header)"]
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 6 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\0\0":
        return ["PE signature not found"]
    machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
    expected = _PE_MACHINES[arch]
    if machine != expected:
        return [f"PE machine 0x{machine:04x} does not match architecture {arch} (expected 0x{expected:04x})"]
    return []


def check_binary_format(data: bytes, target: str) -> list[str]:
    """Validate the executable format, architecture and linkage for *target*."""
    os_name, arch, _ext, _binary = TARGETS[target]
    base_arch = arch.removesuffix("-musl")
    if os_name == "linux":
        return _check_elf(data, base_arch, require_static=target in MUSL_TARGETS)
    if os_name == "macos":
        return _check_macho(data, base_arch)
    if os_name == "windows":
        return _check_pe(data, base_arch)
    return [f"no binary format check implemented for target {target}"]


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


def _read_binary(path: Path, target: str) -> bytes | None:
    """Return the binary bytes stored in the archive for *target*."""
    _os_name, _arch, ext, binary_name = TARGETS[target]
    try:
        if ext == "tar.gz":
            with tarfile.open(path, "r:gz") as archive:
                member = archive.getmember(binary_name)
                handle = archive.extractfile(member)
                return handle.read() if handle is not None else None
        with zipfile.ZipFile(path) as archive:
            return archive.read(binary_name)
    except (KeyError, OSError, tarfile.TarError, zipfile.BadZipFile):
        return None


def check_archive(path: Path, version: str, target: str, skip_binary_format: bool = False) -> list[str]:
    """Validate one release archive and return a list of problems."""
    _os_name, _arch, ext, _binary = TARGETS[target]
    if not path.is_file():
        return [f"missing archive: {path.name}"]
    expected = expected_members(target)
    try:
        if ext == "tar.gz":
            errors = _inspect_tar(path, expected)
        else:
            errors = _inspect_zip(path, expected)
    except (OSError, tarfile.TarError, zipfile.BadZipFile) as error:
        return [f"cannot read archive {path.name}: {error}"]
    if skip_binary_format:
        return errors
    binary = _read_binary(path, target)
    if binary is None:
        errors.append("cannot read binary from archive for format verification")
        return errors
    errors.extend(check_binary_format(binary, target))
    return errors


def run_native_smoke_test(dist_dir: Path, version: str, targets: list[str]) -> None:
    """Extract host-runnable archives and check ``hysteria-r version``."""
    candidates = [target for target in native_targets() if target in targets]
    if not candidates:
        print("native smoke test: no host-runnable target among the verified targets; skipping")
        return
    expected_output = f"hysteria-r {version}"
    for target in candidates:
        archive_path = dist_dir / archive_name(version, target)
        data = _read_binary(archive_path, target)
        if data is None:
            raise SystemExit(f"error: native smoke test cannot read {archive_path.name}")
        _os_name, _arch, _ext, binary_name = TARGETS[target]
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
                raise SystemExit(f"error: cannot execute native binary for {target}: {error}")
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
    skip_binary_format: bool = False,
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
        problems = check_archive(path, version, target, skip_binary_format=skip_binary_format)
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
        print(f"  {target:<18} {name:<52} {size:>10} bytes  sha256 {digest_prefix}...")
    if skip_binary_format:
        print("binary format checks: skipped (--skip-binary-format)")

    if run_native:
        run_native_smoke_test(dist_dir, version, targets)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Verify Hysteria-R release artifacts.")
    parser.add_argument("--dir", type=Path, default=Path("dist"), help="artifact directory (default: dist)")
    parser.add_argument("--version", required=True, help="expected release version, e.g. 0.4.0")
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
        help="unpack every host-runnable archive and run 'hysteria-r version'",
    )
    parser.add_argument(
        "--skip-binary-format",
        action="store_true",
        help="skip ELF/Mach-O/PE format checks (only for release-tooling smoke tests with stub binaries)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    targets = args.targets if args.targets else list(TARGETS)
    verify_release(
        args.dir,
        args.version,
        targets,
        run_native=args.run_native,
        skip_binary_format=args.skip_binary_format,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
