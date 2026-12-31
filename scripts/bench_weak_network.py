#!/usr/bin/env python3
"""Weak-network benchmark for Hysteria-R and the official Hysteria binary.

A userspace UDP relay adds half of the requested RTT to each direction and
independently drops a percentage of packets, mirroring tests/network.rs.
Each trial starts a fresh client process against the same server and runs the
client's `speedtest --data-size N` command, so both directions are measured on
one authenticated connection.

Usage examples:
    python3 scripts/bench_weak_network.py
    python3 scripts/bench_weak_network.py --targets official --rtts 100,250 --losses 5
    python3 scripts/bench_weak_network.py --targets both --rtts 20,100,250 --losses 0,1,5
    python3 scripts/bench_weak_network.py --cross --rtts 250 --losses 5
    python3 scripts/bench_weak_network.py --pairs official:rust --bandwidth auto

Notes:
- The official binary defaults to /tmp/hysteria-official; pass --official-bin
  to override. If it is missing, pairs that need it are skipped with a hint.
- The Rust binary defaults to target/release/hysteria-r (build it with
  `cargo build --release --locked` first).
- `--pairs server:client,...` selects exact combinations; otherwise
  `--targets` runs same-implementation pairs and `--cross` adds both cross
  pairs (useful to check interoperability).
- `--bandwidth auto` omits the bandwidth section so both sides use their
  adaptive congestion controller instead of fixed-rate pacing.
- `--congestion {bbr,reno}` and `--bbr-profile {standard,conservative,aggressive}`
  write a `congestion:` block (`type`, `bbrProfile`) to both server and client
  configs. The default (`bbr` + `standard`) omits the block so baseline binaries
  and older configs remain comparable; Reno ignores the BBR profile.
- Download throughput is client-observed for both targets. The official
  `speedtest` upload figure is server-observed (it excludes the final summary
  RTT), whereas the Rust `speedtest` CLI reports client-observed upload time;
  tests/network.rs prints both definitions for the Rust-to-Rust case.
"""

from __future__ import annotations

import argparse
import heapq
import json
import os
import random
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ANSI = re.compile(r"\x1b\[[0-9;]*m")
OFFICIAL_DEFAULT = Path("/tmp/hysteria-official")
RUST_DEFAULT = REPO / "target" / "release" / "hysteria-r"


def strip_ansi(text: str) -> str:
    return ANSI.sub("", text)


def read_text(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def free_udp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


class Relay(threading.Thread):
    """Single-socket FIFO relay: one-way delay = rtt/2, independent loss."""

    def __init__(self, remote: tuple[str, int], rtt_ms: int, loss_pct: int, seed: int):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.setblocking(False)
        self.addr = self.sock.getsockname()
        self.remote = remote
        self.delay = rtt_ms / 2000.0
        self.loss = loss_pct
        self.rng = random.Random(seed)
        self.client: tuple[str, int] | None = None
        self.stop_event = threading.Event()
        self.ready = threading.Event()
        self.seq = 0
        self.queue: list[tuple[float, int, bytes, tuple[str, int]]] = []
        self.stats = {
            "down_packets": 0,
            "down_bytes": 0,
            "down_dropped": 0,
            "up_packets": 0,
            "up_bytes": 0,
            "up_dropped": 0,
        }

    def run(self) -> None:
        self.ready.set()
        try:
            while not self.stop_event.is_set():
                now = time.monotonic()
                timeout = 0.05
                if self.queue:
                    timeout = max(0.0, min(0.05, self.queue[0][0] - now))
                readable, _, _ = select.select([self.sock], [], [], timeout)
                if readable:
                    try:
                        data, source = self.sock.recvfrom(65536)
                    except BlockingIOError:
                        data = b""
                        source = None
                    if source is not None:
                        self._handle(data, source)
                now = time.monotonic()
                while self.queue and self.queue[0][0] <= now:
                    _, _, data, target = heapq.heappop(self.queue)
                    try:
                        self.sock.sendto(data, target)
                    except OSError:
                        pass
        finally:
            try:
                self.sock.close()
            except OSError:
                pass

    def _handle(self, data: bytes, source: tuple[str, int]) -> None:
        if source == self.remote:
            if self.client is None:
                return
            target = self.client
            direction = "down"
        else:
            if self.client is None:
                self.client = source
            elif source != self.client:
                return
            target = self.remote
            direction = "up"
        self.stats[f"{direction}_packets"] += 1
        self.stats[f"{direction}_bytes"] += len(data)
        if self.loss and self.rng.randrange(100) < self.loss:
            self.stats[f"{direction}_dropped"] += 1
            return
        self.seq += 1
        heapq.heappush(self.queue, (time.monotonic() + self.delay, self.seq, data, target))

    def stop(self) -> dict[str, int]:
        self.stop_event.set()
        self.join(timeout=2.0)
        return dict(self.stats)


def generate_cert(workdir: Path, official: Path | None, rust: Path | None) -> tuple[Path, Path]:
    cert = workdir / "server.crt"
    key = workdir / "server.key"
    # The Rust `cert` command refuses to overwrite; each pair regenerates.
    cert.unlink(missing_ok=True)
    key.unlink(missing_ok=True)
    if official is not None:
        cmd = [
            str(official), "cert", "--host", "localhost",
            "--cert", str(cert), "--key", str(key), "--overwrite",
        ]
    elif rust is not None:
        cmd = [str(rust), "cert", "--host", "localhost", "--cert", str(cert), "--key", str(key)]
    else:
        raise RuntimeError("no binary available to generate a test certificate")
    result = subprocess.run(cmd, cwd=workdir, capture_output=True, text=True, timeout=15)
    if result.returncode != 0 or not cert.exists() or not key.exists():
        raise RuntimeError(f"certificate generation failed: {result.stderr.strip() or result.stdout.strip()}")
    return cert, key


def bandwidth_block(bw: str, indent: str = "") -> str:
    if bw.lower() in ("", "auto", "none", "0"):
        return ""
    return f"{indent}bandwidth:\n{indent}  up: {bw}\n{indent}  down: {bw}\n"


def congestion_block(congestion: str, bbr_profile: str, indent: str = "") -> str:
    """Emit `congestion:` only when it differs from the implicit bbr/standard."""
    if congestion == "bbr" and bbr_profile == "standard":
        return ""
    lines = [f"{indent}congestion:", f"{indent}  type: {congestion}"]
    if congestion == "bbr":
        lines.append(f"{indent}  bbrProfile: {bbr_profile}")
    return "\n".join(lines) + "\n"


def wait_ready(proc: subprocess.Popen, log: Path, markers: tuple[str, ...], timeout: float = 8.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(
                f"server exited with code {proc.returncode}:\n{read_text(log)[-2000:]}"
            )
        text = strip_ansi(read_text(log))
        if any(marker in text for marker in markers):
            return
        time.sleep(0.05)
    raise RuntimeError(f"server did not become ready in {timeout:.0f}s:\n{read_text(log)[-2000:]}")


def stop_process(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=3)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        try:
            proc.kill()
            proc.wait(timeout=2)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            pass


def parse_official_speed(output: str) -> tuple[float | None, float | None]:
    """Return (download_mbps, upload_mbps) from `hysteria speedtest` logs."""
    download = upload = None
    for raw in output.splitlines():
        line = strip_ansi(raw)
        match = re.search(r'"speed":\s*"([0-9.]+)\s*(bps|Kbps|Mbps|Gbps)"', line)
        if not match:
            continue
        value = float(match.group(1))
        unit = match.group(2)
        mbps = value / 1_000_000 if unit == "bps" else value / 1_000 if unit == "Kbps" else value if unit == "Mbps" else value * 1_000
        if "download complete" in line:
            download = mbps
        elif "upload complete" in line:
            upload = mbps
    return download, upload


def parse_rust_speed(output: str) -> tuple[float | None, float | None]:
    """Return (download_mbps, upload_mbps) from `hysteria-r speedtest` output."""
    download = upload = None
    for raw in output.splitlines():
        line = strip_ansi(raw).strip()
        match = re.match(r"^(download|upload)\s+([0-9.]+)\s+Mbps$", line)
        if match:
            if match.group(1) == "download":
                download = float(match.group(2))
            else:
                upload = float(match.group(2))
    return download, upload


@dataclass
class Trial:
    server: str
    client: str
    rtt_ms: int
    loss_pct: int
    repeat: int
    congestion: str
    bbr_profile: str
    download_mbps: float | None
    upload_mbps: float | None
    wire_down_bytes: int
    wire_up_bytes: int
    pkt_down: int
    pkt_up: int
    dropped_down: int
    dropped_up: int
    error: str | None = None

    @property
    def pair(self) -> str:
        return f"{self.server}->{self.client}"


def run_trial(
    pair: str,
    client_target: str,
    binary: Path,
    client_template: Path,
    server_addr: tuple[str, int],
    workdir: Path,
    rtt_ms: int,
    loss_pct: int,
    repeat: int,
    data_size: int,
    seed: int,
    timeout: float,
    verbose: bool,
    congestion: str,
    bbr_profile: str,
) -> Trial:
    relay = Relay(server_addr, rtt_ms, loss_pct, seed + rtt_ms * 1009 + loss_pct * 101 + repeat)
    relay.start()
    relay.ready.wait(timeout=2.0)
    cfg = workdir / f"client-{pair.replace('->', '-')}-{rtt_ms}-{loss_pct}-{repeat}.yaml"
    cfg.write_text(client_template.read_text().replace("__RELAY_PORT__", str(relay.addr[1])))
    if client_target == "official":
        cmd = [str(binary), "speedtest", "-c", str(cfg), "--data-size", str(data_size), "--disable-update-check"]
        parser = parse_official_speed
    else:
        cmd = [str(binary), "speedtest", "-c", str(cfg), "--data-size", str(data_size)]
        parser = parse_rust_speed
    error = None
    download = upload = None
    stdout = ""
    try:
        result = subprocess.run(cmd, cwd=workdir, capture_output=True, text=True, timeout=timeout)
        stdout = result.stdout + "\n" + result.stderr
        if result.returncode != 0:
            error = f"client exited with code {result.returncode}: {strip_ansi(stdout)[-1200:]}"
        else:
            download, upload = parser(stdout)
            if download is None or upload is None:
                error = f"could not parse speed test output: {strip_ansi(stdout)[-1200:]}"
    except subprocess.TimeoutExpired as exc:
        stdout = (exc.stdout or "") + "\n" + (exc.stderr or "")
        error = f"client timed out after {timeout:.0f}s"
    finally:
        # Give CONNECTION_CLOSE / final ACKs a moment to traverse the relay.
        time.sleep(0.05)
        stats = relay.stop()
    if error and verbose:
        print(strip_ansi(stdout), file=sys.stderr)
    return Trial(
        server=pair.split("->")[0],
        client=client_target,
        rtt_ms=rtt_ms,
        loss_pct=loss_pct,
        repeat=repeat,
        congestion=congestion,
        bbr_profile=bbr_profile,
        download_mbps=download,
        upload_mbps=upload,
        wire_down_bytes=stats["down_bytes"],
        wire_up_bytes=stats["up_bytes"],
        pkt_down=stats["down_packets"],
        pkt_up=stats["up_packets"],
        dropped_down=stats["down_dropped"],
        dropped_up=stats["up_dropped"],
        error=error,
    )


def bench_pair(
    server_target: str,
    client_target: str,
    server_bin: Path,
    client_bin: Path,
    workdir: Path,
    rtts: list[int],
    losses: list[int],
    data_size: int,
    repeats: int,
    seed: int,
    bw: str,
    timeout: float,
    verbose: bool,
    congestion: str,
    bbr_profile: str,
) -> list[Trial]:
    pair = f"{server_target}->{client_target}"
    official = server_bin if server_target == "official" else (client_bin if client_target == "official" else None)
    rust = server_bin if server_target == "rust" else (client_bin if client_target == "rust" else None)
    cert, key = generate_cert(workdir, official, rust)
    server_port = free_udp_port()
    server_yaml = workdir / f"server-{pair.replace('->', '-')}.yaml"
    server_yaml.write_text(
        f"""listen: 127.0.0.1:{server_port}
tls:
  cert: {cert}
  key: {key}
auth:
  type: password
  password: experiment
speedTest: true
{bandwidth_block(bw)}{congestion_block(congestion, bbr_profile)}"""
    )
    template = workdir / f"client-template-{pair.replace('->', '-')}.yaml"
    template.write_text(
        f"""server: 127.0.0.1:__RELAY_PORT__
auth: experiment
tls:
  sni: localhost
  ca: {cert}
{bandwidth_block(bw)}{congestion_block(congestion, bbr_profile)}"""
    )
    server_log = workdir / f"server-{pair.replace('->', '-')}.log"
    with open(server_log, "w") as log:
        proc = subprocess.Popen(
            [str(server_bin), "server", "-c", str(server_yaml)],
            cwd=workdir,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
    try:
        markers = ("server up and running",) if server_target == "official" else ("server ready",)
        wait_ready(proc, server_log, markers)
        # Let the server process settle before the first trial.
        time.sleep(0.3)
        results = []
        for rtt in rtts:
            for loss in losses:
                for repeat in range(repeats):
                    trial = run_trial(
                        pair=pair,
                        client_target=client_target,
                        binary=client_bin,
                        client_template=template,
                        server_addr=("127.0.0.1", server_port),
                        workdir=workdir,
                        rtt_ms=rtt,
                        loss_pct=loss,
                        repeat=repeat,
                        data_size=data_size,
                        seed=seed,
                        timeout=timeout,
                        verbose=verbose,
                        congestion=congestion,
                        bbr_profile=bbr_profile,
                    )
                    results.append(trial)
                    print(
                        f"[{pair}] rtt={rtt}ms loss={loss}% repeat={repeat} "
                        f"download={fmt(trial.download_mbps)} upload={fmt(trial.upload_mbps)} "
                        f"wire_down={trial.wire_down_bytes / 1024:.0f}KiB "
                        f"wire_up={trial.wire_up_bytes / 1024:.0f}KiB "
                        f"pkts={trial.pkt_down}/{trial.pkt_up} "
                        f"drop={trial.dropped_down}/{trial.dropped_up}"
                        + (f" ERROR={trial.error}" if trial.error else ""),
                        flush=True,
                    )
        return results
    finally:
        stop_process(proc)


def fmt(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.2f}"


def print_summary(results: list[Trial]) -> None:
    print()
    print("pair               rtt_ms  loss_pct  download_mbps  upload_mbps  wire_down_KiB  wire_up_KiB  pkt_down  pkt_up  drop_down  drop_up")
    print("-----------------  ------  --------  -------------  -----------  -------------  -----------  --------  ------  ---------  -------")
    for item in results:
        print(
            f"{item.pair:<17}  {item.rtt_ms:>6}  {item.loss_pct:>8}  "
            f"{fmt(item.download_mbps):>13}  {fmt(item.upload_mbps):>11}  "
            f"{item.wire_down_bytes / 1024:>13.0f}  {item.wire_up_bytes / 1024:>11.0f}  "
            f"{item.pkt_down:>8}  {item.pkt_up:>6}  {item.dropped_down:>9}  {item.dropped_up:>7}"
        )
    print()
    print("download is client-observed for both targets; official upload is server-observed")
    print("(excludes the final summary RTT), rust CLI upload is client-observed.")


def parse_int_list(text: str) -> list[int]:
    values = [int(part) for part in text.split(",") if part.strip()]
    if not values:
        raise argparse.ArgumentTypeError("expected a comma-separated list of integers")
    return values


def parse_pairs(text: str) -> list[tuple[str, str]]:
    pairs = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if ":" not in part:
            raise argparse.ArgumentTypeError(f"invalid pair {part!r}; expected server:client")
        server, client = (side.strip() for side in part.split(":", 1))
        if server not in ("official", "rust") or client not in ("official", "rust"):
            raise argparse.ArgumentTypeError(f"invalid pair {part!r}; sides are official or rust")
        pairs.append((server, client))
    if not pairs:
        raise argparse.ArgumentTypeError("expected at least one server:client pair")
    return pairs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--targets", choices=("official", "rust", "both"), default="both")
    parser.add_argument("--cross", action="store_true", help="also run official->rust and rust->official pairs")
    parser.add_argument("--pairs", type=parse_pairs, default=None, help="explicit server:client pairs, e.g. rust:official")
    parser.add_argument("--official-bin", type=Path, default=OFFICIAL_DEFAULT)
    parser.add_argument("--rust-bin", type=Path, default=RUST_DEFAULT)
    parser.add_argument("--rtts", type=parse_int_list, default=[20, 100, 250], help="comma-separated added RTTs in ms")
    parser.add_argument("--losses", type=parse_int_list, default=[0, 5], help="comma-separated loss percentages")
    parser.add_argument("--data-size", type=int, default=1_000_000, help="bytes per direction")
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--seed", type=int, default=20261231)
    parser.add_argument("--bandwidth", default="8 Mbps", help="per-direction cap, or 'auto' for adaptive mode")
    parser.add_argument("--congestion", choices=("bbr", "reno"), default="bbr", help="congestion.type for both sides")
    parser.add_argument(
        "--bbr-profile",
        choices=("standard", "conservative", "aggressive"),
        default="standard",
        help="congestion.bbrProfile when --congestion bbr",
    )
    parser.add_argument("--timeout", type=float, default=40.0, help="seconds per client trial")
    parser.add_argument("--workdir", type=Path, default=None, help="keep configs and logs in this directory")
    parser.add_argument("--json", type=Path, default=None, help="write raw trial results as JSON")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    if args.pairs is not None:
        pairs = args.pairs
    else:
        same = ["official", "rust"] if args.targets == "both" else [args.targets]
        pairs = [(target, target) for target in same]
        if args.cross:
            pairs += [("official", "rust"), ("rust", "official")]
    # De-duplicate while preserving order.
    seen: set[tuple[str, str]] = set()
    unique_pairs = []
    for pair in pairs:
        if pair not in seen:
            seen.add(pair)
            unique_pairs.append(pair)
    pairs = unique_pairs

    paths = {"official": args.official_bin, "rust": args.rust_bin}
    binaries: dict[str, Path | None] = {}
    for target, path in paths.items():
        if not path.exists():
            hint = (
                "build it or pass --official-bin PATH"
                if target == "official"
                else "run `cargo build --release --locked` or pass --rust-bin PATH"
            )
            print(f"warning: {target} binary not found at {path}; {hint}", file=sys.stderr)
            binaries[target] = None
        elif not os.access(path, os.X_OK):
            print(f"warning: {path} is not executable; skipping {target}", file=sys.stderr)
            binaries[target] = None
        else:
            binaries[target] = path

    runnable = [
        pair for pair in pairs
        if binaries.get(pair[0]) is not None and binaries.get(pair[1]) is not None
    ]
    if not runnable:
        print("error: no runnable server:client pair; nothing to benchmark", file=sys.stderr)
        return 2

    workdir = args.workdir
    cleanup = False
    if workdir is None:
        workdir = Path(tempfile.mkdtemp(prefix="hysteria-bench-"))
        cleanup = True
    else:
        workdir.mkdir(parents=True, exist_ok=True)
    mode = "adaptive" if args.bandwidth.lower() in ("", "auto", "none", "0") else args.bandwidth
    print(f"workdir: {workdir}")
    print(
        f"config: bandwidth={mode}, congestion={args.congestion}, "
        f"bbr_profile={args.bbr_profile}, data_size={args.data_size}, repeats={args.repeats}"
    )
    results: list[Trial] = []
    try:
        for server_target, client_target in runnable:
            pair = f"{server_target}->{client_target}"
            print(f"\n=== {pair} ===", flush=True)
            server_bin = binaries[server_target]
            client_bin = binaries[client_target]
            assert server_bin is not None and client_bin is not None
            results.extend(
                bench_pair(
                    server_target=server_target,
                    client_target=client_target,
                    server_bin=server_bin,
                    client_bin=client_bin,
                    workdir=workdir,
                    rtts=args.rtts,
                    losses=args.losses,
                    data_size=args.data_size,
                    repeats=args.repeats,
                    seed=args.seed,
                    bw=args.bandwidth,
                    timeout=args.timeout,
                    verbose=args.verbose,
                    congestion=args.congestion,
                    bbr_profile=args.bbr_profile,
                )
            )
    finally:
        if cleanup:
            shutil.rmtree(workdir, ignore_errors=True)
    print_summary(results)
    if args.json:
        args.json.write_text(json.dumps([asdict(item) | {"pair": item.pair} for item in results], indent=2))
        print(f"wrote {args.json}")
    return 0 if all(item.error is None for item in results) else 1


if __name__ == "__main__":
    sys.exit(main())
