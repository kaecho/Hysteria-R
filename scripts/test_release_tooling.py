#!/usr/bin/env python3
"""Self-tests for the Hysteria-R release tooling.

These tests need no real build artifacts: they synthesise minimal ELF, Mach-O
and PE stubs with the expected headers so packaging, checksum generation,
archive inspection and binary format/linkage checks can be exercised on every
CI run (see the ``tooling`` job in ``.github/workflows/ci.yml``).

Run directly or through unittest::

    python3 scripts/test_release_tooling.py
    python3 -m unittest scripts/test_release_tooling.py -v
"""

from __future__ import annotations

import contextlib
import io
import struct
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from package_release import (  # noqa: E402
    MUSL_TARGETS,
    TARGETS,
    archive_name,
    build_archive,
    expected_members,
)
from release_checksums import CHECKSUM_FILE, generate_checksums, verify_checksums  # noqa: E402
from verify_release import check_binary_format, check_archive, verify_release  # noqa: E402

VERSION = "0.4.0"
ALL_TARGETS = list(TARGETS)

_ELF_MACHINES = {"x86_64": 62, "aarch64": 183}
_MACHO_CPUS = {"x86_64": 0x01000007, "aarch64": 0x0100000C}


def _phdr(p_type: int, p_flags: int, offset: int, vaddr: int, filesz: int, memsz: int, align: int) -> bytes:
    return struct.pack("<IIQQQQQQ", p_type, p_flags, offset, vaddr, vaddr, filesz, memsz, align)


def elf_binary(arch: str, static: bool) -> bytes:
    """Build a minimal 64-bit little-endian ELF with or without PT_INTERP."""
    machine = _ELF_MACHINES[arch]
    interp = b"/lib64/ld-linux-x86-64.so.2\x00" if arch == "x86_64" else b"/lib/ld-linux-aarch64.so.1\x00"
    if static:
        phdrs = [_phdr(1, 5, 0, 0x400000, 0x1000, 0x1000, 0x1000)]
    else:
        phdrs = [
            _phdr(3, 4, 0x100, 0x400100, len(interp), len(interp), 1),
            _phdr(1, 5, 0, 0x400000, 0x1000, 0x1000, 0x1000),
        ]
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header = ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2,  # ET_EXEC
        machine,
        1,
        0,
        64,
        0,
        0,
        64,
        56,
        len(phdrs),
        0,
        0,
        0,
    )
    data = bytearray(header + b"".join(phdrs))
    if not static:
        data.extend(b"\x00" * (0x100 - len(data)))
        data.extend(interp)
    return bytes(data)


def macho_binary(arch: str) -> bytes:
    cpu = _MACHO_CPUS[arch]
    return struct.pack("<IIIIIIII", 0xFEEDFACF, cpu, 0, 2, 0, 0, 0, 0) + b"\x00" * 32


def macho_universal(*arches: str) -> bytes:
    entries = b""
    offset = 0x1000
    for arch in arches:
        entries += struct.pack(">IIIII", _MACHO_CPUS[arch], 0, offset, 0x100, 12)
        offset += 0x100
    header = struct.pack(">II", 0xCAFEBABE, len(arches))
    return header + entries + b"\x00" * 16


def pe_binary(arch: str) -> bytes:
    data = bytearray(0x200)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", data, 0x84, 0x8664 if arch == "x86_64" else 0xAA64)
    return bytes(data)


def stub_binary(target: str) -> bytes:
    """Return a header-correct stub binary for *target*."""
    os_name, arch, _ext, _binary = TARGETS[target]
    base_arch = arch.removesuffix("-musl")
    if os_name == "linux":
        return elf_binary(base_arch, static=target in MUSL_TARGETS)
    if os_name == "macos":
        return macho_binary(base_arch)
    return pe_binary(base_arch)


def write_stub(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    path.chmod(0o755)


def make_dist(dist: Path, targets: list[str] | None = None, binary_overrides: dict[str, bytes] | None = None) -> None:
    """Package stub binaries for *targets* into *dist* and write SHA256SUMS."""
    targets = targets if targets is not None else ALL_TARGETS
    binary_overrides = binary_overrides or {}
    with tempfile.TemporaryDirectory(prefix="hysteria-r-stub-") as temp_dir:
        for target in targets:
            stub = Path(temp_dir) / f"binary-{target}"
            write_stub(stub, binary_overrides.get(target, stub_binary(target)))
            with contextlib.redirect_stdout(io.StringIO()):
                build_archive(VERSION, target, stub, dist)
    with contextlib.redirect_stdout(io.StringIO()):
        generate_checksums(dist)


class ReleaseToolingTests(unittest.TestCase):
    def test_targets_include_musl_and_archive_names(self) -> None:
        self.assertIn("linux-x86_64-musl", TARGETS)
        self.assertIn("linux-aarch64-musl", TARGETS)
        self.assertEqual(len(TARGETS), 7)
        self.assertEqual(MUSL_TARGETS, {"linux-x86_64-musl", "linux-aarch64-musl"})
        self.assertEqual(archive_name(VERSION, "linux-x86_64"), f"hysteria-r_{VERSION}_linux_x86_64.tar.gz")
        self.assertEqual(
            archive_name(VERSION, "linux-x86_64-musl"),
            f"hysteria-r_{VERSION}_linux_x86_64-musl.tar.gz",
        )
        self.assertEqual(
            archive_name(VERSION, "linux-aarch64-musl"),
            f"hysteria-r_{VERSION}_linux_aarch64-musl.tar.gz",
        )

    def test_package_all_targets_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            dist = Path(temp_dir) / "dist"
            make_dist(dist)
            expected_files = {archive_name(VERSION, target) for target in ALL_TARGETS}
            self.assertEqual({path.name for path in dist.iterdir()}, expected_files | {CHECKSUM_FILE})
            verify_checksums(dist)
            with contextlib.redirect_stdout(io.StringIO()):
                verify_release(dist, VERSION, ALL_TARGETS)

    def test_archives_contain_expected_members_and_are_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            first = Path(temp_dir) / "first"
            second = Path(temp_dir) / "second"
            make_dist(first, ["linux-x86_64-musl", "windows-x86_64"])
            make_dist(second, ["linux-x86_64-musl", "windows-x86_64"])
            for target in ("linux-x86_64-musl", "windows-x86_64"):
                name = archive_name(VERSION, target)
                self.assertEqual((first / name).read_bytes(), (second / name).read_bytes())
                self.assertEqual(check_archive(first / name, VERSION, target), [])
                if target.startswith("windows"):
                    self.assertEqual(expected_members(target)[0], "hysteria-r.exe")

    def test_verify_rejects_missing_extra_and_tampered_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            dist = Path(temp_dir) / "dist"
            make_dist(dist, ["linux-x86_64", "linux-x86_64-musl"])

            # Unexpected extra artifact.
            extra = dist / "unexpected.txt"
            extra.write_text("extra", encoding="utf-8")
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                verify_release(dist, VERSION, ["linux-x86_64", "linux-x86_64-musl"])
            extra.unlink()

            # Missing artifact.
            archive = dist / archive_name(VERSION, "linux-x86_64")
            saved = archive.read_bytes()
            archive.unlink()
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                verify_release(dist, VERSION, ["linux-x86_64", "linux-x86_64-musl"])
            archive.write_bytes(saved)

            # Tampered archive (checksum mismatch).
            tampered = bytearray(saved)
            tampered[-1] ^= 0xFF
            archive.write_bytes(bytes(tampered))
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                verify_release(dist, VERSION, ["linux-x86_64", "linux-x86_64-musl"])
            archive.write_bytes(saved)

            # Sanity: restored directory verifies again.
            with contextlib.redirect_stdout(io.StringIO()):
                verify_release(dist, VERSION, ["linux-x86_64", "linux-x86_64-musl"])

    def test_binary_format_checks(self) -> None:
        for target in ALL_TARGETS:
            self.assertEqual(check_binary_format(stub_binary(target), target), [], target)

        # A musl archive must contain a static ELF without PT_INTERP.
        dynamic = elf_binary("x86_64", static=False)
        errors = check_binary_format(dynamic, "linux-x86_64-musl")
        self.assertTrue(any("dynamically linked" in error for error in errors), errors)
        # A glibc archive must contain a dynamic ELF with PT_INTERP.
        static = elf_binary("x86_64", static=True)
        errors = check_binary_format(static, "linux-x86_64")
        self.assertTrue(any("statically linked" in error for error in errors), errors)
        # Architecture mismatches are caught.
        errors = check_binary_format(elf_binary("aarch64", static=True), "linux-x86_64-musl")
        self.assertTrue(any("does not match architecture" in error for error in errors), errors)
        errors = check_binary_format(macho_binary("x86_64"), "macos-aarch64")
        self.assertTrue(any("do not include aarch64" in error for error in errors), errors)
        # Universal Mach-O binaries carrying the target architecture are accepted.
        self.assertEqual(check_binary_format(macho_universal("x86_64", "aarch64"), "macos-aarch64"), [])
        # Non-PE data is rejected for Windows.
        errors = check_binary_format(elf_binary("x86_64", static=False), "windows-x86_64")
        self.assertTrue(any("PE executable" in error for error in errors), errors)

    def test_verify_rejects_wrong_binary_format(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            dist = Path(temp_dir) / "dist"
            make_dist(
                dist,
                ["linux-x86_64", "linux-x86_64-musl"],
                binary_overrides={"linux-x86_64-musl": elf_binary("x86_64", static=False)},
            )
            stderr = io.StringIO()
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(stderr):
                verify_release(dist, VERSION, ["linux-x86_64", "linux-x86_64-musl"])
            self.assertIn("dynamically linked", stderr.getvalue())

    def test_skip_binary_format_for_stub_smoke_tests(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            dist = Path(temp_dir) / "dist"
            shell_stub = b"#!/bin/sh\necho 'hysteria-r 0.4.0'\n"
            make_dist(dist, ["linux-x86_64"], binary_overrides={"linux-x86_64": shell_stub})
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                verify_release(dist, VERSION, ["linux-x86_64"])
            with contextlib.redirect_stdout(io.StringIO()):
                verify_release(dist, VERSION, ["linux-x86_64"], skip_binary_format=True)

    def test_checksums_reject_unlisted_and_tampered_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            dist = Path(temp_dir) / "dist"
            make_dist(dist, ["macos-aarch64"])
            unlisted = dist / "extra.bin"
            unlisted.write_bytes(b"x")
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                verify_checksums(dist)
            unlisted.unlink()
            archive = dist / archive_name(VERSION, "macos-aarch64")
            original = archive.read_bytes()
            archive.write_bytes(original + b"\x00")
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                verify_checksums(dist)

    def test_package_rejects_invalid_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            binary = root / "binary"
            write_stub(binary, stub_binary("linux-x86_64"))
            with self.assertRaises(SystemExit):
                build_archive("not-a-version", "linux-x86_64", binary, root / "dist")
            with self.assertRaises(SystemExit):
                build_archive(VERSION, "linux-riscv64", binary, root / "dist")
            empty = root / "empty"
            empty.write_bytes(b"")
            with self.assertRaises(SystemExit):
                build_archive(VERSION, "linux-x86_64", empty, root / "dist")
            with self.assertRaises(SystemExit):
                build_archive(VERSION, "linux-x86_64", root / "missing", root / "dist")


def main() -> int:
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(ReleaseToolingTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
