#!/usr/bin/env python3
"""Self-contained client/server runtime smoke test for Hysteria-R.

The test only uses the Python standard library and loopback sockets, so it
runs on Linux, macOS and Windows (including GitHub-hosted runners) without
root privileges or external services.

It exercises the real binaries end to end:

1. ``hysteria-r cert`` generates a self-signed certificate.
2. ``hysteria-r server`` starts with a generated config and ephemeral port.
3. ``hysteria-r client`` starts with TCP and UDP forwarding listeners.
4. ``hysteria-r check`` validates both profiles.
5. ``hysteria-r ping`` reports an authenticated QUIC round-trip time.
6. ``hysteria-r speedtest`` transfers data in both directions.
7. TCP forwarding echoes a 64 KiB payload (including half-close).
8. UDP forwarding echoes datagrams in both directions.

Usage::

    python3 scripts/runtime_smoke.py --binary target/release/hysteria-r
    python3 scripts/runtime_smoke.py \
        --binary target/release/hysteria-r.exe --version 0.4.0

Exit status is 0 on success. On failure the server and client logs are printed
to stderr and the temporary directory is kept for inspection unless
``--keep`` was not set (it is removed automatically on success).
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BINARY = REPO_ROOT / "target" / "release" / ("hysteria-r.exe" if sys.platform == "win32" else "hysteria-r")

SECRET = "runtime-smoke-secret"
TCP_PAYLOAD_SIZE = 64 * 1024
UDP_PAYLOADS = (b"runtime-smoke", bytes((index * 37 + 11) % 256 for index in range(1024)))


class SmokeError(RuntimeError):
    """Raised when a smoke-test step fails."""


def log(message: str) -> None:
    print(f"[runtime-smoke] {message}", flush=True)


def read_cargo_version() -> str | None:
    cargo_toml = REPO_ROOT / "Cargo.toml"
    try:
        text = cargo_toml.read_text(encoding="utf-8")
    except OSError:
        return None
    match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    return match.group(1) if match else None


def run_command(args: list[str], cwd: Path, timeout: float) -> subprocess.CompletedProcess[str]:
    """Run a command to completion and return its captured output."""
    log("run: " + " ".join(args))
    try:
        result = subprocess.run(
            args,
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise SmokeError(f"command timed out after {timeout:.0f}s: {' '.join(args)}") from error
    except OSError as error:
        raise SmokeError(f"cannot execute {args[0]}: {error}") from error
    if result.returncode != 0:
        raise SmokeError(
            f"command failed with exit code {result.returncode}: {' '.join(args)}\n"
            f"--- stdout ---\n{result.stdout}\n--- stderr ---\n{result.stderr}"
        )
    return result


def parse_log_record(line: str) -> tuple[str | None, dict]:
    """Parse a console or JSON log line into (message, fields)."""
    if line.startswith("{"):
        try:
            value = json.loads(line)
            if isinstance(value, dict) and "msg" in value:
                return value.get("msg"), value
        except json.JSONDecodeError:
            pass
    parts = line.split("\t")
    if len(parts) >= 3:
        msg = parts[2]
        fields: dict = {}
        if len(parts) >= 4:
            try:
                parsed = json.loads(parts[3])
                if isinstance(parsed, dict):
                    fields = parsed
            except json.JSONDecodeError:
                pass
        return msg, fields
    return None, {}


def server_ready_parser(line: str) -> str | None:
    """Return the bound listen address from `server up and running`."""
    msg, fields = parse_log_record(line)
    if msg == "server up and running":
        addr = fields.get("listen")
        return str(addr) if addr else None
    return None


def client_listener_parser(line: str) -> str | None:
    """Return the bound address of each forwarding listener record."""
    msg, fields = parse_log_record(line)
    if msg in ("TCP forwarding listening", "UDP forwarding listening"):
        addr = fields.get("addr")
        return str(addr) if addr else None
    return None


class ManagedProcess:
    """A child process whose output is drained and scanned for ready lines."""

    def __init__(self, name: str, args: list[str], cwd: Path, ready_parser, ready_count: int) -> None:
        self.name = name
        self.ready_parser = ready_parser
        self.ready_count = ready_count
        self.ready: list[str] = []
        self._lines: list[str] = []
        self._lock = threading.Lock()
        self._ready_event = threading.Event()
        log(f"start {name}: " + " ".join(args))
        try:
            self.proc = subprocess.Popen(
                args,
                cwd=str(cwd),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except OSError as error:
            raise SmokeError(f"cannot execute {args[0]}: {error}") from error
        self._readers = [
            threading.Thread(target=self._drain, args=(stream,), daemon=True)
            for stream in (self.proc.stdout, self.proc.stderr)
            if stream is not None
        ]
        for reader in self._readers:
            reader.start()

    def _drain(self, stream) -> None:
        try:
            for line in stream:
                line = line.rstrip("\r\n")
                if not line:
                    continue
                with self._lock:
                    self._lines.append(line)
                    matched = self.ready_parser(line)
                    if matched is not None:
                        self.ready.append(matched.strip())
                        if len(self.ready) >= self.ready_count:
                            self._ready_event.set()
        except (OSError, ValueError):
            pass

    def logs(self) -> str:
        with self._lock:
            return "\n".join(self._lines)

    def wait_ready(self, timeout: float) -> list[str]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._ready_event.wait(0.1):
                return list(self.ready)
            if self.proc.poll() is not None:
                # Let the reader threads drain whatever is left in the pipes.
                time.sleep(0.3)
                raise SmokeError(
                    f"{self.name} exited with code {self.proc.returncode} before becoming ready\n"
                    f"--- {self.name} output ---\n{self.logs()}"
                )
        raise SmokeError(
            f"timed out after {timeout:.0f}s waiting for {self.name} ready line\n"
            f"--- {self.name} output ---\n{self.logs()}"
        )

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        for reader in self._readers:
            reader.join(timeout=2)


def split_host_port(address: str) -> tuple[str, int]:
    host, _, port = address.rpartition(":")
    if not host or not port:
        raise SmokeError(f"cannot parse ready address {address!r}")
    return host.strip("[]"), int(port)


class TcpEchoServer:
    def __init__(self) -> None:
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(8)
        self._listener.settimeout(0.2)
        self._stop = threading.Event()
        self.port = self._listener.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._echo, args=(conn,), daemon=True).start()

    def _echo(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(10)
            try:
                while not self._stop.is_set():
                    data = conn.recv(65536)
                    if not data:
                        return
                    conn.sendall(data)
            except OSError:
                return

    def close(self) -> None:
        self._stop.set()
        try:
            self._listener.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


class UdpEchoServer:
    def __init__(self) -> None:
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._socket.bind(("127.0.0.1", 0))
        self._socket.settimeout(0.2)
        self._stop = threading.Event()
        self.port = self._socket.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                data, peer = self._socket.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                self._socket.sendto(data, peer)
            except OSError:
                return

    def close(self) -> None:
        self._stop.set()
        try:
            self._socket.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


def tcp_echo_roundtrip(local: tuple[str, int], timeout: float) -> None:
    payload = bytes((index * 37 + 11) % 256 for index in range(TCP_PAYLOAD_SIZE))
    with socket.create_connection(local, timeout=timeout) as stream:
        stream.settimeout(timeout)
        stream.sendall(payload)
        stream.shutdown(socket.SHUT_WR)
        chunks: list[bytes] = []
        while True:
            data = stream.recv(65536)
            if not data:
                break
            chunks.append(data)
    received = b"".join(chunks)
    if received != payload:
        raise SmokeError(
            f"TCP forwarding corrupted data: sent {len(payload)} bytes, received {len(received)} bytes"
        )


def udp_echo_roundtrip(local: tuple[str, int], timeout: float) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind(("127.0.0.1", 0))
        client.settimeout(timeout)
        for payload in UDP_PAYLOADS:
            client.sendto(payload, local)
            data, _peer = client.recvfrom(65535)
            if data != payload:
                raise SmokeError(
                    f"UDP forwarding mismatch: sent {len(payload)} bytes, received {len(data)} bytes"
                )


def check_version(binary: Path, expected: str | None, cwd: Path) -> None:
    result = run_command([str(binary), "version"], cwd, timeout=20)
    output = result.stdout.strip()
    if not output.startswith("hysteria-r "):
        raise SmokeError(f"unexpected version output: {output!r}")
    if expected is not None and output != f"hysteria-r {expected}":
        raise SmokeError(f"version mismatch: expected 'hysteria-r {expected}', got {output!r}")
    log(f"version: {output}")


def run_smoke(binary: Path, workdir: Path, expected_version: str | None, speedtest_bytes: int) -> None:
    binary = binary.resolve()
    if not binary.is_file():
        raise SmokeError(f"binary not found: {binary}")
    if sys.platform != "win32" and not binary.stat().st_mode & 0o111:
        raise SmokeError(f"binary is not executable: {binary}")

    check_version(binary, expected_version, workdir)

    # 1. Certificate.
    run_command(
        [str(binary), "--disable-update-check", "cert", "--host", "localhost", "--cert", "cert.pem", "--key", "key.pem"],
        workdir,
        timeout=30,
    )
    for name in ("cert.pem", "key.pem"):
        path = workdir / name
        if not path.is_file() or path.stat().st_size == 0:
            raise SmokeError(f"cert command did not create {name}")
    log("certificate generated")

    # 2. Echo targets.
    tcp_echo = TcpEchoServer()
    udp_echo = UdpEchoServer()
    server: ManagedProcess | None = None
    client: ManagedProcess | None = None
    try:
        server_yaml = (
            "listen: 127.0.0.1:0\n"
            "tls:\n"
            "  cert: cert.pem\n"
            "  key: key.pem\n"
            "auth:\n"
            "  type: password\n"
            f"  password: {SECRET}\n"
            "speedTest: true\n"
        )
        client_yaml = (
            f"server: 127.0.0.1:1\n"  # replaced once the server is ready
            f"auth: {SECRET}\n"
            "tls:\n"
            "  sni: localhost\n"
            "  ca: cert.pem\n"
            "tcpForwarding:\n"
            "  - listen: 127.0.0.1:0\n"
            f"    remote: 127.0.0.1:{tcp_echo.port}\n"
            "udpForwarding:\n"
            "  - listen: 127.0.0.1:0\n"
            f"    remote: 127.0.0.1:{udp_echo.port}\n"
            "    timeout: 15s\n"
        )
        (workdir / "server.yaml").write_text(server_yaml, encoding="utf-8")

        run_command(
            [str(binary), "--disable-update-check", "check", "--server", "-c", "server.yaml"],
            workdir,
            timeout=20,
        )

        server = ManagedProcess(
            "server",
            [str(binary), "--disable-update-check", "server", "-c", "server.yaml"],
            workdir,
            server_ready_parser,
            1,
        )
        server_addr = server.wait_ready(timeout=30)[0]
        split_host_port(server_addr)
        log(f"server ready at {server_addr}")

        (workdir / "client.yaml").write_text(client_yaml.replace("127.0.0.1:1", server_addr, 1), encoding="utf-8")
        run_command(
            [str(binary), "--disable-update-check", "check", "-c", "client.yaml"],
            workdir,
            timeout=20,
        )

        client = ManagedProcess(
            "client",
            [str(binary), "--disable-update-check", "client", "-c", "client.yaml"],
            workdir,
            client_listener_parser,
            2,
        )
        ready = client.wait_ready(timeout=30)
        tcp_local = split_host_port(ready[0])
        udp_local = split_host_port(ready[1])
        log(f"client ready: tcp={ready[0]} udp={ready[1]}")

        # 3. Authenticated round trip time.
        ping = run_command(
            [str(binary), "--disable-update-check", "ping", "-c", "client.yaml"],
            workdir,
            timeout=30,
        )
        ping_output = ping.stdout + ping.stderr
        if not re.search(r"RTT \d+(?:\.\d+)? ms", ping_output):
            raise SmokeError(f"ping did not report an RTT:\n{ping_output}")
        log("ping passed: " + ping.stdout.strip().splitlines()[-1])

        # 4. Speed test in both directions.
        speed = run_command(
            [
                str(binary),
                "--disable-update-check",
                "speedtest",
                "-c",
                "client.yaml",
                "--data-size",
                str(speedtest_bytes),
            ],
            workdir,
            timeout=90,
        )
        speed_lines = [line.strip() for line in speed.stdout.splitlines() if line.strip()]
        for direction in ("download", "upload"):
            if not any(re.fullmatch(rf"{direction} \d+(?:\.\d+)? Mbps", line) for line in speed_lines):
                raise SmokeError(f"speedtest did not report {direction} rate:\n{speed.stdout}")
        log("speedtest passed: " + ", ".join(speed_lines))

        # 5. TCP forwarding.
        tcp_echo_roundtrip(tcp_local, timeout=20)
        log(f"TCP forwarding passed ({TCP_PAYLOAD_SIZE} bytes echoed)")

        # 6. UDP forwarding.
        udp_echo_roundtrip(udp_local, timeout=20)
        log(f"UDP forwarding passed ({len(UDP_PAYLOADS)} datagrams echoed)")
    finally:
        if client is not None:
            client.stop()
        if server is not None:
            server.stop()
        tcp_echo.close()
        udp_echo.close()

    # After an orderly stop, surface any unexpected logs only when verbose.
    log("all runtime smoke checks passed")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Self-contained Hysteria-R runtime smoke test.")
    parser.add_argument(
        "--binary",
        type=Path,
        default=DEFAULT_BINARY,
        help=f"path to the hysteria-r binary (default: {DEFAULT_BINARY})",
    )
    parser.add_argument(
        "--version",
        default=None,
        help="expected package version (default: read from Cargo.toml when available)",
    )
    parser.add_argument(
        "--speedtest-bytes",
        type=int,
        default=131072,
        help="bytes per direction for the speed test (default: 131072)",
    )
    parser.add_argument("--keep", action="store_true", help="keep the temporary working directory")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    expected_version = args.version if args.version is not None else read_cargo_version()
    workdir = Path(tempfile.mkdtemp(prefix="hysteria-r-runtime-smoke-"))
    success = False
    try:
        run_smoke(args.binary, workdir, expected_version, args.speedtest_bytes)
        success = True
    except SmokeError as error:
        print(f"error: {error}", file=sys.stderr)
    finally:
        if args.keep or not success:
            print(f"[runtime-smoke] working directory kept at {workdir}", file=sys.stderr)
        else:
            shutil.rmtree(workdir, ignore_errors=True)
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
