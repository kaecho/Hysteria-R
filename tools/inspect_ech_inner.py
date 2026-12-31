#!/usr/bin/env python3
"""Decrypt and structurally inspect the ECH inner ClientHello of a capture.

Usage:
  tools/inspect_ech_inner.py --capture tools/fixtures/official_chrome_parrot_ech.json \
      --key /tmp/echkeys/ech3.pem

The ECH key file is the "ECH KEYS" PEM produced by `hysteria ech` (or
`sing-box generate ech-keypair`): uint16 len | X25519 private key, uint16 len |
ECHConfig. The script implements HPKE base-mode open (X25519/HKDF-SHA256/
AES-128-GCM) and prints the decrypted ClientHelloInner structure.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import re
import struct
import sys

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# HPKE identifiers (RFC 9180)
KEM_X25519_HKDF_SHA256 = 0x0020
KDF_HKDF_SHA256 = 0x0001
AEAD_AES_128_GCM = 0x0001


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


def _labeled_extract(suite_id: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return _hkdf_extract(salt, b"HPKE-v1" + suite_id + label + ikm)


def _labeled_expand(suite_id: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    return _hkdf_expand(
        prk,
        struct.pack("!H", length) + b"HPKE-v1" + suite_id + label + info,
        length,
    )


def hpke_open(
    priv_bytes: bytes,
    enc: bytes,
    ciphertext: bytes,
    aad: bytes,
    info: bytes,
    kem_id: int = KEM_X25519_HKDF_SHA256,
    kdf_id: int = KDF_HKDF_SHA256,
    aead_id: int = AEAD_AES_128_GCM,
) -> bytes:
    suite_kem = b"KEM" + struct.pack("!H", kem_id)
    suite_hpke = b"HPKE" + struct.pack("!HHH", kem_id, kdf_id, aead_id)
    priv = X25519PrivateKey.from_private_bytes(priv_bytes)
    pk_r = priv.public_key().public_bytes_raw()
    dh = priv.exchange(X25519PublicKey.from_public_bytes(enc))
    eae_prk = _labeled_extract(suite_kem, b"", b"eae_prk", dh)
    shared_secret = _labeled_expand(suite_kem, eae_prk, b"shared_secret", enc + pk_r, 32)
    psk_id_hash = _labeled_extract(suite_hpke, b"", b"psk_id_hash", b"")
    info_hash = _labeled_extract(suite_hpke, b"", b"info_hash", info)
    ks_context = b"\x00" + psk_id_hash + info_hash
    secret = _labeled_extract(suite_hpke, shared_secret, b"secret", b"")
    key = _labeled_expand(suite_hpke, secret, b"key", ks_context, 16)
    nonce = _labeled_expand(suite_hpke, secret, b"base_nonce", ks_context, 12)
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


def load_ech_key(path: str) -> tuple[bytes, bytes]:
    pem = open(path, encoding="utf-8").read()
    m = re.search(r"-----BEGIN ECH KEYS-----(.*?)-----END ECH KEYS-----", pem, re.S)
    if not m:
        raise ValueError("no ECH KEYS PEM block")
    blob = base64.b64decode("".join(m.group(1).split()))
    pos = 0
    priv_len = struct.unpack("!H", blob[pos : pos + 2])[0]
    pos += 2
    priv = blob[pos : pos + priv_len]
    pos += priv_len
    cfg_len = struct.unpack("!H", blob[pos : pos + 2])[0]
    pos += 2
    cfg = blob[pos : pos + cfg_len]
    return priv, cfg


def reassemble_crypto(capture: dict) -> bytes:
    stream = bytearray(capture["crypto_stream_len"])
    for p in capture["packets"]:
        if p.get("kind") != "initial":
            continue
        for f in p.get("frames", []):
            if f["type"] == "CRYPTO":
                data = bytes.fromhex(f["data"])
                stream[f["offset"] : f["offset"] + len(data)] = data
    return bytes(stream)


def find_ech_ext(body: bytes) -> tuple[int, int, bytes]:
    """Return (extension_data_offset, extension_len, extension_data)."""
    pos = 0
    pos += 2 + 32
    sid_len = body[pos]
    pos += 1 + sid_len
    cs_len = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2 + cs_len
    comp_len = body[pos]
    pos += 1 + comp_len
    ext_total = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2
    end = pos + ext_total
    while pos < end:
        etype, elen = struct.unpack("!HH", body[pos : pos + 4])
        pos += 4
        data = body[pos : pos + elen]
        if etype == 0xFE0D:
            return pos, elen, data
        pos += elen
    raise ValueError("no ECH extension in ClientHello")


def decrypt_inner(capture: dict, priv: bytes, cfg: bytes) -> bytes:
    stream = reassemble_crypto(capture)
    body = stream[4:]
    data_pos, _, data = find_ech_ext(body)
    ch_type = data[0]
    if ch_type != 0:
        raise ValueError(f"not an outer ECH ClientHello (type {ch_type})")
    kdf, aead = struct.unpack("!HH", data[1:5])
    enc_len = struct.unpack("!H", data[6:8])[0]
    enc = data[8 : 8 + enc_len]
    payload_len = struct.unpack("!H", data[8 + enc_len : 10 + enc_len])[0]
    payload = data[10 + enc_len : 10 + enc_len + payload_len]
    payload_off = data_pos + 10 + enc_len
    aad = bytearray(body)
    aad[payload_off : payload_off + payload_len] = b"\x00" * payload_len
    info = b"tls ech\0" + cfg
    return hpke_open(priv, enc, payload, bytes(aad), info, kdf_id=kdf, aead_id=aead)


def parse_inner(data: bytes) -> dict:
    pos = 0
    legacy = data[pos : pos + 2].hex()
    pos += 2
    random = data[pos : pos + 32].hex()
    pos += 32
    sid_len = data[pos]
    pos += 1
    sid = data[pos : pos + sid_len].hex()
    pos += sid_len
    cs_len = struct.unpack("!H", data[pos : pos + 2])[0]
    pos += 2
    cs = [struct.unpack("!H", data[pos + i : pos + i + 2])[0] for i in range(0, cs_len, 2)]
    pos += cs_len
    comp_len = data[pos]
    pos += 1
    comp = list(data[pos : pos + comp_len])
    pos += comp_len
    ext_total = struct.unpack("!H", data[pos : pos + 2])[0]
    pos += 2
    ext_end = pos + ext_total
    exts = []
    while pos < ext_end:
        etype, elen = struct.unpack("!HH", data[pos : pos + 4])
        pos += 4
        edata = data[pos : pos + elen]
        pos += elen
        ext = {"type": etype, "len": elen}
        if etype == 0x0000:
            nlen = struct.unpack("!H", edata[3:5])[0]
            ext["server_name"] = edata[5 : 5 + nlen].decode("ascii", "replace")
        elif etype == 0xFD00:
            l = edata[0]
            ext["outer_extensions"] = [
                struct.unpack("!H", edata[1 + i : 3 + i])[0] for i in range(0, l, 2)
            ]
        elif etype == 0x0039:
            ext["transport_params_len"] = elen
        elif etype == 0xFE0D:
            ext["ech_inner"] = edata.hex()
        elif etype == 0x002B:
            ext["versions"] = [
                struct.unpack("!H", edata[1 + i : 3 + i])[0] for i in range(0, edata[0], 2)
            ]
        exts.append(ext)
    pad = data[ext_end:]
    return {
        "total_len": len(data),
        "legacy_version": legacy,
        "session_id_len": sid_len,
        "cipher_suites": [f"0x{x:04x}" for x in cs],
        "compression_methods": comp,
        "extensions_len": ext_total,
        "extensions": exts,
        "extension_order_hex": [f"0x{e['type']:04x}" for e in exts],
        "padding_len": len(pad),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--out", help="write decrypted EncodedClientHelloInner bytes here")
    parser.add_argument("--json", action="store_true", help="emit JSON only")
    args = parser.parse_args()
    capture = json.load(open(args.capture, encoding="utf-8"))
    priv, cfg = load_ech_key(args.key)
    inner = decrypt_inner(capture, priv, cfg)
    if args.out:
        open(args.out, "wb").write(inner)
    parsed = parse_inner(inner)
    if args.json:
        print(json.dumps(parsed, indent=2))
    else:
        print(f"inner len {parsed['total_len']}  sid_len {parsed['session_id_len']}  padding {parsed['padding_len']}")
        print(f"cipher suites {parsed['cipher_suites']}")
        print(f"extension order {parsed['extension_order_hex']}")
        for e in parsed["extensions"]:
            print(" ", e)
    return 0


if __name__ == "__main__":
    sys.exit(main())
