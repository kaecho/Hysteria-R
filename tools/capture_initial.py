#!/usr/bin/env python3
"""Capture and structurally decode QUIC Initial packets from a Hysteria client.

Binds a local UDP socket, optionally spawns a client pointed at it, decrypts the
QUIC Initial packets using the connection ID derived keys, reassembles the
CRYPTO stream, and prints/writes a structural summary of the ClientHello and
transport parameters.

Usage:
  # Spawn the official binary with a generated client config:
  tools/capture_initial.py --spawn /tmp/hysteria-official -- \
      --write-config /tmp/client.yaml \
      --config 'server: 127.0.0.1:{port}
auth: test
tls:
  sni: localhost
  insecure: true
' client -c /tmp/client.yaml

  # Capture an already running client on a known port:
  tools/capture_initial.py --listen-port 45678 --timeout 3
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import socket
import struct
import subprocess
import sys
import time
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")


# ---------------------------------------------------------------------------
# HKDF (RFC 5869) and TLS 1.3 HKDF-Expand-Label
# ---------------------------------------------------------------------------

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac_sha256(salt, ikm)


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    import hmac

    return hmac.new(key, data, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac_sha256(prk, t + info + bytes([counter]))
        out += t
        counter += 1
    return out[:length]


def hkdf_expand_label(secret: bytes, label: bytes, context: bytes, length: int) -> bytes:
    full_label = b"tls13 " + label
    info = struct.pack("!H", length) + bytes([len(full_label)]) + full_label + bytes([len(context)]) + context
    return hkdf_expand(secret, info, length)


def initial_keys(dcid: bytes) -> tuple[bytes, bytes, bytes]:
    """Return (key, iv, hp_key) for client Initial packets."""
    initial_secret = hkdf_extract(QUIC_V1_SALT, dcid)
    client_initial = hkdf_expand_label(initial_secret, b"client in", b"", 32)
    key = hkdf_expand_label(client_initial, b"quic key", b"", 16)
    iv = hkdf_expand_label(client_initial, b"quic iv", b"", 12)
    hp = hkdf_expand_label(client_initial, b"quic hp", b"", 16)
    return key, iv, hp


# ---------------------------------------------------------------------------
# Varints and packet parsing
# ---------------------------------------------------------------------------

def read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(buf):
        raise ValueError("truncated varint")
    first = buf[pos]
    length = 1 << (first >> 6)
    if pos + length > len(buf):
        raise ValueError("truncated varint")
    val = first & 0x3F
    for b in buf[pos + 1 : pos + length]:
        val = (val << 8) | b
    return val, pos + length


def append_varint(out: bytearray, value: int) -> None:
    if value < (1 << 6):
        out.append(value)
    elif value < (1 << 14):
        out += struct.pack("!H", 0x4000 | value)
    elif value < (1 << 30):
        out += struct.pack("!I", 0x80000000 | value)
    else:
        out += struct.pack("!Q", 0xC000000000000000 | value)


def aes_ecb_encrypt(key: bytes, block: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    cipher = Cipher(algorithms.AES(key), modes.ECB())
    enc = cipher.encryptor()
    return enc.update(block) + enc.finalize()


def parse_long_header(datagram: bytes) -> dict[str, Any] | None:
    if len(datagram) < 7:
        return None
    first = datagram[0]
    if not (first & 0x80):
        return None
    version = struct.unpack("!I", datagram[1:5])[0]
    pos = 5
    dcid_len = datagram[pos]
    pos += 1
    dcid = datagram[pos : pos + dcid_len]
    pos += dcid_len
    scid_len = datagram[pos]
    pos += 1
    scid = datagram[pos : pos + scid_len]
    pos += scid_len
    pkt_type = (first & 0x30) >> 4
    if version != 1 or pkt_type != 0:  # only QUIC v1 Initial
        return {
            "kind": "non-initial-long",
            "version": version,
            "pkt_type": pkt_type,
            "first_byte": first,
            "dcid": dcid.hex(),
            "scid": scid.hex(),
            "size": len(datagram),
        }
    token_len, pos = read_varint(datagram, pos)
    token = datagram[pos : pos + token_len]
    pos += token_len
    length, pos = read_varint(datagram, pos)
    pn_offset = pos
    pn_len = (first & 0x03) + 1
    return {
        "kind": "initial",
        "first_byte": first,
        "version": version,
        "dcid": dcid,
        "scid": scid,
        "token": token,
        "length": length,
        "pn_offset": pn_offset,
        "pn_len": pn_len,
        "size": len(datagram),
        "datagram": datagram,
    }


def decrypt_initial(pkt: dict[str, Any]) -> tuple[int, int, int, bytes]:
    """Return (pn, unprotected pn_len, header_len, plaintext payload)."""
    datagram: bytes = pkt["datagram"]
    dcid: bytes = pkt["dcid"]
    key, iv, hp = initial_keys(dcid)
    pn_offset = pkt["pn_offset"]
    sample = datagram[pn_offset + 4 : pn_offset + 4 + 16]
    mask = aes_ecb_encrypt(hp, sample)
    first = datagram[0] ^ (mask[0] & 0x0F)
    pn_len = (first & 0x03) + 1
    pn_bytes = bytes(datagram[pn_offset + i] ^ mask[1 + i] for i in range(pn_len))
    pn = int.from_bytes(pn_bytes, "big")
    aad = bytes([first]) + datagram[1:pn_offset] + pn_bytes
    nonce = bytearray(iv)
    pn_full = pn.to_bytes(12, "big")
    for i in range(12):
        nonce[i] ^= pn_full[i]
    payload_end = pkt["pn_offset"] + pkt["length"]
    ciphertext = datagram[pn_offset + pn_len : payload_end]
    plaintext = AESGCM(key).decrypt(bytes(nonce), ciphertext, aad)
    return pn, pn_len, pn_offset + pn_len, plaintext


def parse_frames(payload: bytes) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    pos = 0
    n = len(payload)
    while pos < n:
        ftype = payload[pos]
        if ftype == 0x00:  # PADDING
            start = pos
            while pos < n and payload[pos] == 0:
                pos += 1
            frames.append({"type": "PADDING", "len": pos - start})
        elif ftype == 0x01:  # PING
            frames.append({"type": "PING"})
            pos += 1
        elif ftype == 0x06:  # CRYPTO
            start = pos
            pos += 1
            offset, pos = read_varint(payload, pos)
            length, pos = read_varint(payload, pos)
            data = payload[pos : pos + length]
            pos += length
            frames.append(
                {
                    "type": "CRYPTO",
                    "offset": offset,
                    "len": length,
                    "frame_len": pos - start,
                    "data": data,
                }
            )
        elif ftype in (0x02, 0x03):  # ACK
            start = pos
            pos += 1
            largest, pos = read_varint(payload, pos)
            delay, pos = read_varint(payload, pos)
            range_count, pos = read_varint(payload, pos)
            first_range, pos = read_varint(payload, pos)
            for _ in range(range_count):
                _, pos = read_varint(payload, pos)
                _, pos = read_varint(payload, pos)
            if ftype == 0x03:
                _, pos = read_varint(payload, pos)
                _, pos = read_varint(payload, pos)
                _, pos = read_varint(payload, pos)
            frames.append({"type": "ACK", "frame_len": pos - start, "largest": largest})
        elif ftype == 0x1C:  # CONNECTION_CLOSE (transport)
            pos += 1
            _, pos = read_varint(payload, pos)
            _, pos = read_varint(payload, pos)
            reason_len, pos = read_varint(payload, pos)
            reason = payload[pos : pos + reason_len]
            pos += reason_len
            frames.append({"type": "CONNECTION_CLOSE", "reason": reason.decode("utf-8", "replace")})
        else:
            frames.append({"type": f"UNKNOWN(0x{ftype:02x})", "at": pos})
            break
    return frames


# ---------------------------------------------------------------------------
# ClientHello / transport parameter parsing
# ---------------------------------------------------------------------------

def parse_transport_params(data: bytes) -> dict[str, Any]:
    params: list[dict[str, Any]] = []
    pos = 0
    while pos < len(data):
        pid, pos = read_varint(data, pos)
        plen, pos = read_varint(data, pos)
        val = data[pos : pos + plen]
        pos += plen
        entry: dict[str, Any] = {"id": pid, "len": plen}
        name = {
            0x00: "original_destination_connection_id",
            0x01: "max_idle_timeout",
            0x02: "stateless_reset_token",
            0x03: "max_udp_payload_size",
            0x04: "initial_max_data",
            0x05: "initial_max_stream_data_bidi_local",
            0x06: "initial_max_stream_data_bidi_remote",
            0x07: "initial_max_stream_data_uni",
            0x08: "initial_max_streams_bidi",
            0x09: "initial_max_streams_uni",
            0x0A: "ack_delay_exponent",
            0x0B: "max_ack_delay",
            0x0C: "disable_active_migration",
            0x0D: "preferred_address",
            0x0E: "active_connection_id_limit",
            0x0F: "initial_source_connection_id",
            0x10: "retry_source_connection_id",
            0x11: "version_information",
            0x20: "max_datagram_frame_size",
            0x2AB2: "grease_quic_bit",
            0x3127: "google_initial_rtt",
            0x3128: "google_connection_options",
            0xFF04DE1B: "min_ack_delay_draft07",
        }.get(pid)
        if name:
            entry["name"] = name
        elif pid % 31 == 27:
            entry["name"] = "GREASE"
        else:
            entry["name"] = f"unknown_0x{pid:x}"
        # Decode values for structural comparison
        if pid in (0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0E, 0x20, 0x2AB2, 0xFF04DE1B):
            try:
                v, _ = read_varint(val, 0)
                entry["value"] = v
            except ValueError:
                entry["value_hex"] = val.hex()
        elif pid in (0x00, 0x0F, 0x10):
            entry["value_hex"] = val.hex()
        elif pid == 0x11:
            if len(val) >= 4:
                chosen = struct.unpack("!I", val[0:4])[0]
                available = [struct.unpack("!I", val[i : i + 4])[0] for i in range(4, len(val), 4)]
                entry["chosen"] = chosen
                entry["available"] = available
        elif pid == 0x3128:
            entry["value_ascii"] = val.decode("ascii", "replace")
            entry["value_hex"] = val.hex()
        elif pid % 31 == 27:
            entry["value_hex"] = val.hex()
        else:
            entry["value_hex"] = val.hex()
        params.append(entry)
    return {"order": [p["id"] for p in params], "params": params}


def parse_client_hello(data: bytes) -> dict[str, Any]:
    # Handshake message header: type(1) + length(3)
    if len(data) < 4 or data[0] != 0x01:
        return {"error": f"not a ClientHello (first byte 0x{data[0]:02x})", "len": len(data)}
    hs_len = int.from_bytes(data[1:4], "big")
    body = data[4 : 4 + hs_len]
    pos = 0
    legacy_version = body[pos : pos + 2].hex()
    pos += 2
    random = body[pos : pos + 32].hex()
    pos += 32
    sid_len = body[pos]
    pos += 1
    session_id = body[pos : pos + sid_len].hex()
    pos += sid_len
    cs_len = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2
    cipher_suites = [struct.unpack("!H", body[pos + i : pos + i + 2])[0] for i in range(0, cs_len, 2)]
    pos += cs_len
    comp_len = body[pos]
    pos += 1
    compression = list(body[pos : pos + comp_len])
    pos += comp_len
    ext_total = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2
    ext_end = pos + ext_total
    extensions: list[dict[str, Any]] = []
    while pos < ext_end:
        etype, elen = struct.unpack("!HH", body[pos : pos + 4])
        pos += 4
        edata = body[pos : pos + elen]
        pos += elen
        ext: dict[str, Any] = {"type": etype, "type_hex": f"0x{etype:04x}", "len": elen}
        try:
            if etype == 0x0000:  # SNI
                ln = struct.unpack("!H", edata[0:2])[0]
                ntype = edata[2]
                nlen = struct.unpack("!H", edata[3:5])[0]
                ext["server_name"] = edata[5 : 5 + nlen].decode("ascii", "replace")
                ext["name_type"] = ntype
            elif etype == 0x000A:  # supported_groups
                ln = struct.unpack("!H", edata[0:2])[0]
                ext["groups"] = [struct.unpack("!H", edata[2 + i : 4 + i])[0] for i in range(0, ln, 2)]
            elif etype == 0x000D:  # signature_algorithms
                ln = struct.unpack("!H", edata[0:2])[0]
                ext["schemes"] = [struct.unpack("!H", edata[2 + i : 4 + i])[0] for i in range(0, ln, 2)]
            elif etype == 0x0010:  # ALPN
                ln = struct.unpack("!H", edata[0:2])[0]
                p = 2
                protos = []
                while p < 2 + ln:
                    l = edata[p]
                    protos.append(edata[p + 1 : p + 1 + l].decode("ascii", "replace"))
                    p += 1 + l
                ext["protocols"] = protos
            elif etype == 0x001B:  # compress_certificate
                ln = struct.unpack("!H", edata[0:2])[0]
                ext["algorithms"] = [struct.unpack("!H", edata[2 + i : 4 + i])[0] for i in range(0, ln, 2)]
            elif etype == 0x002B:  # supported_versions
                ln = edata[0]
                ext["versions"] = [struct.unpack("!H", edata[1 + i : 3 + i])[0] for i in range(0, ln, 2)]
            elif etype == 0x002D:  # psk_key_exchange_modes
                ln = edata[0]
                ext["modes"] = list(edata[1 : 1 + ln])
            elif etype == 0x0033:  # key_share
                ln = struct.unpack("!H", edata[0:2])[0]
                p = 2
                shares = []
                while p < 2 + ln:
                    group = struct.unpack("!H", edata[p : p + 2])[0]
                    kl = struct.unpack("!H", edata[p + 2 : p + 4])[0]
                    shares.append({"group": group, "len": kl, "key_hex": edata[p + 4 : p + 4 + kl].hex()})
                    p += 4 + kl
                ext["shares"] = shares
            elif etype == 0x0039:  # quic_transport_parameters
                ext["transport_params"] = parse_transport_params(edata)
            elif etype == 0x44CD:  # ALPS new codepoint (17613)
                ln = struct.unpack("!H", edata[0:2])[0]
                p = 2
                protos = []
                while p < 2 + ln:
                    l = edata[p]
                    protos.append(edata[p + 1 : p + 1 + l].decode("ascii", "replace"))
                    p += 1 + l
                ext["protocols"] = protos
            elif etype == 0xFE0D:  # ECH
                ch_type = edata[0]
                kdf, aead = struct.unpack("!HH", edata[1:5])
                config_id = edata[5]
                enc_len = struct.unpack("!H", edata[6:8])[0]
                enc = edata[8 : 8 + enc_len]
                payload_len = struct.unpack("!H", edata[8 + enc_len : 10 + enc_len])[0]
                ext["ech"] = {
                    "ch_type": ch_type,
                    "kdf": kdf,
                    "aead": aead,
                    "config_id": config_id,
                    "enc_len": enc_len,
                    "payload_len": payload_len,
                    "inner_len_guess": payload_len - 16,
                }
            elif etype == 0xCA34:  # trust_anchors
                ln = struct.unpack("!H", edata[0:2])[0]
                p = 2
                anchors = []
                while p < 2 + ln:
                    l = edata[p]
                    anchors.append(edata[p + 1 : p + 1 + l].hex())
                    p += 1 + l
                ext["anchors"] = anchors
            else:
                ext["data_hex"] = edata.hex()
        except Exception as e:  # noqa: BLE001 - keep decoding other extensions
            ext["parse_error"] = f"{type(e).__name__}: {e}"
            ext["data_hex"] = edata.hex()
        extensions.append(ext)
    return {
        "handshake_len": hs_len,
        "total_len": 4 + hs_len,
        "legacy_version": legacy_version,
        "random": random,
        "session_id_len": sid_len,
        "session_id": session_id,
        "cipher_suites": cipher_suites,
        "cipher_suites_hex": [f"0x{x:04x}" for x in cipher_suites],
        "compression_methods": compression,
        "extensions_len": ext_total,
        "extension_order": [e["type"] for e in extensions],
        "extension_order_hex": [f"0x{e['type']:04x}" for e in extensions],
        "extensions": extensions,
    }


# ---------------------------------------------------------------------------
# Capture loop
# ---------------------------------------------------------------------------

def capture(sock: socket.socket, timeout: float, max_datagrams: int = 32) -> list[tuple[bytes, tuple]]:
    sock.settimeout(0.2)
    datagrams: list[tuple[bytes, tuple]] = []
    first_seen: float | None = None
    while True:
        if first_seen is not None and time.monotonic() - first_seen > timeout:
            break
        if len(datagrams) >= max_datagrams:
            break
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            if first_seen is None and time.monotonic() - start_time > timeout:
                break
            continue
        if first_seen is None:
            first_seen = time.monotonic()
        datagrams.append((data, addr))
    return datagrams


def analyze(datagrams: list[tuple[bytes, tuple]]) -> dict[str, Any]:
    packets = []
    crypto_chunks: list[tuple[int, bytes]] = []
    for idx, (data, addr) in enumerate(datagrams):
        pkt = parse_long_header(data)
        entry: dict[str, Any] = {
            "index": idx,
            "size": len(data),
            "from": f"{addr[0]}:{addr[1]}",
        }
        if pkt is None:
            entry["kind"] = "not-long-header"
            packets.append(entry)
            continue
        if pkt["kind"] != "initial":
            entry.update({k: v for k, v in pkt.items() if k != "datagram"})
            packets.append(entry)
            continue
        entry.update(
            {
                "kind": "initial",
                "first_byte": f"0x{pkt['first_byte']:02x}",
                "version": pkt["version"],
                "dcid_len": len(pkt["dcid"]),
                "dcid": pkt["dcid"].hex(),
                "scid_len": len(pkt["scid"]),
                "scid": pkt["scid"].hex(),
                "token_len": len(pkt["token"]),
                "length": pkt["length"],
                "pn_len": pkt["pn_len"],
            }
        )
        try:
            pn, pn_len, header_len, payload = decrypt_initial(pkt)
            frames = parse_frames(payload)
            entry["pn"] = pn
            entry["pn_len"] = pn_len
            entry["header_len"] = header_len
            entry["payload_len"] = len(payload)
            entry["frames"] = [
                {k: (v.hex() if k == "data" else v) for k, v in f.items()} for f in frames
            ]
            for f in frames:
                if f["type"] == "CRYPTO":
                    crypto_chunks.append((f["offset"], f["data"]))
        except Exception as e:  # noqa: BLE001
            entry["decrypt_error"] = f"{type(e).__name__}: {e}"
        packets.append(entry)

    result: dict[str, Any] = {
        "datagram_count": len(datagrams),
        "packets": packets,
    }

    # Reassemble CRYPTO stream
    if crypto_chunks:
        total = max(off + len(d) for off, d in crypto_chunks)
        stream = bytearray(b"\x00" * total)
        covered = bytearray(total)
        for off, d in crypto_chunks:
            stream[off : off + len(d)] = d
            for i in range(off, off + len(d)):
                covered[i] = 1
        result["crypto_stream_len"] = total
        result["crypto_contiguous"] = all(covered)
        try:
            result["client_hello"] = parse_client_hello(bytes(stream))
        except Exception as e:  # noqa: BLE001
            result["client_hello_error"] = f"{type(e).__name__}: {e}"
    return result


def write_config(template: str, port: int, path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(template.replace("{port}", str(port)))


def main() -> int:
    global start_time
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--listen-port", type=int, default=0)
    parser.add_argument("--timeout", type=float, default=2.0, help="seconds to wait/capture after first datagram")
    parser.add_argument("--max-datagrams", type=int, default=32)
    parser.add_argument("--out", help="write JSON summary here")
    parser.add_argument("--write-config", help="write the --config template with {port} substituted")
    parser.add_argument("--config", default="", help="client config template (use {port})")
    parser.add_argument("--spawn", help="shell-style command to spawn after binding (e.g. 'hysteria client -c cfg.yaml')")
    args = parser.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.bind, args.listen_port))
    port = sock.getsockname()[1]
    print(f"listening on {args.bind}:{port}", file=sys.stderr)

    proc = None
    spawn_cmd = (
        shlex.split(args.spawn.replace("{port}", str(port))) if args.spawn else None
    )
    if spawn_cmd:
        if args.write_config and args.config:
            write_config(args.config, port, args.write_config)
        proc = subprocess.Popen(spawn_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if proc.stdout:
            # Drain asynchronously so the child cannot block on a full pipe.
            import threading

            def drain() -> None:
                for line in proc.stdout:  # type: ignore[union-attr]
                    print(f"[client] {line}", end="", file=sys.stderr)

            threading.Thread(target=drain, daemon=True).start()

    start_time = time.monotonic()
    datagrams = capture(sock, args.timeout, args.max_datagrams)
    if proc is not None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    sock.close()

    summary = analyze(datagrams)
    text = json.dumps(summary, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text + "\n")
        print(f"wrote {args.out}", file=sys.stderr)
    print(text)
    return 0


start_time = time.monotonic()

if __name__ == "__main__":
    sys.exit(main())
