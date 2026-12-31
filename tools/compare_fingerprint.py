#!/usr/bin/env python3
"""Compare a captured Hysteria QUIC Initial flight against ChromeParrot's structure.

The reference shape is the one emitted by the official Hysteria v2.14.1 binary
with ChromeParrot enabled (captured by tools/capture_initial.py). Exact random
bytes (DCID, key shares, GREASE ids, extension order, ECH payload length) differ
on every connection; this tool checks the structural fingerprint instead.

Usage:
  tools/compare_fingerprint.py --official tools/fixtures/official_chrome_parrot.json \
      --candidate tools/fixtures/rust_chrome_parrot.json

Exit code is 0 if every structural check passes.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

# Chrome's QUIC ClientHello shape, as emitted by upstream quic-go ChromeParrot.
EXPECTED_CIPHER_SUITES = [0x1301, 0x1302, 0x1303]
EXPECTED_EXTENSIONS = {
    0x0000,  # server_name
    0x000A,  # supported_groups
    0x000D,  # signature_algorithms
    0x0010,  # ALPN
    0x001B,  # compress_certificate
    0x002B,  # supported_versions
    0x002D,  # psk_key_exchange_modes
    0x0033,  # key_share
    0x0039,  # quic_transport_parameters
    0x44CD,  # application_settings (ALPS new codepoint)
    0xCA34,  # trust_anchors
    0xFE0D,  # encrypted_client_hello (real or GREASE)
}
EXPECTED_GROUPS = [0x11EC, 0x001D, 0x0017, 0x0018]
EXPECTED_SIGALGS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201]
EXPECTED_KEY_SHARES = [(0x11EC, 1216), (0x001D, 32)]
EXPECTED_ALPN = ["h3"]
EXPECTED_TRUST_ANCHORS = [
    "82df130201", "82df130206", "82df13020d", "82df13020e", "82df13020f",
    "82df130212", "82df130213", "82df130214",
    "839a648c9b2d0107", "839a648c9b2d0108", "839a648c9b2d0109", "839a648c9b2d010a",
    "839a648c9b2d010b", "839a648c9b2d010c", "839a648c9b2d010d", "839a648c9b2d0112",
    "839a648c9b2d0113",
    "d6790901", "d6790904", "d6790905", "d6790906", "d6790907", "d6790908",
    "d679090a", "d679090b", "d679090c", "d679090d", "d679090f",
]
EXPECTED_TP_VALUES = {
    0x01: 30000,
    0x03: 1472,
    0x04: 15728640,
    0x05: 6291456,
    0x06: 6291456,
    0x07: 6291456,
    0x08: 100,
    0x09: 103,
    0x20: 65536,
}
OMITTED_TP_IDS = {0x0A, 0x0B, 0x0C, 0x0E, 0x2AB2, 0xFF04DE1B}
EXPECTED_TP_IDS = set(EXPECTED_TP_VALUES) | {0x0F, 0x11, 0x3128}
ECH_PAYLOAD_LENS = {144, 176, 208, 240}


class Report:
    def __init__(self, title: str) -> None:
        self.title = title
        self.failures: list[str] = []
        self.checks = 0

    def check(self, ok: bool, name: str, detail: str = "") -> None:
        self.checks += 1
        if not ok:
            self.failures.append(f"{name}: {detail}")
            print(f"  FAIL {name}: {detail}")
        else:
            print(f"  ok   {name}" + (f" ({detail})" if detail else ""))

    def eq(self, name: str, actual: Any, expected: Any) -> None:
        self.check(actual == expected, name, f"expected {expected!r}, got {actual!r}")


def first_flight(d: dict[str, Any]) -> list[dict[str, Any]]:
    """Initial datagrams that make up the first ClientHello flight."""
    out: list[dict[str, Any]] = []
    for p in d.get("packets", []):
        if p.get("kind") != "initial":
            continue
        out.append(p)
        # The first flight ends once the ClientHello is fully covered and no
        # middle bytes remain; official ChromeParrot sends it in two datagrams.
        if len(out) >= 2 and d.get("crypto_contiguous"):
            break
    return out


def check_initial(r: Report, d: dict[str, Any]) -> None:
    flight = first_flight(d)
    r.check(len(flight) >= 2, "initial flight has >=2 datagrams", f"got {len(flight)}")
    r.check(d.get("crypto_contiguous") is True, "CRYPTO stream contiguous", f"got {d.get('crypto_contiguous')}")
    for idx, p in enumerate(flight[:2]):
        prefix = f"datagram[{idx}]"
        r.eq(f"{prefix}.size", p.get("size"), 1250)
        r.eq(f"{prefix}.dcid_len", p.get("dcid_len"), 8)
        r.eq(f"{prefix}.scid_len", p.get("scid_len"), 0)
        r.eq(f"{prefix}.version", p.get("version"), 1)
        r.eq(f"{prefix}.token_len", p.get("token_len"), 0)
        r.eq(f"{prefix}.pn", p.get("pn"), idx + 1)
        # header + payload + tag = 1250
        r.eq(f"{prefix}.header_len+payload_len+16", p.get("header_len", 0) + p.get("payload_len", 0) + 16, 1250)
        frames = p.get("frames", [])
        types = {f["type"] for f in frames}
        r.check(types <= {"CRYPTO", "PING", "PADDING"}, f"{prefix}.frame types", f"got {sorted(types)}")
        pings = sum(1 for f in frames if f["type"] == "PING")
        r.check(2 <= pings <= 10, f"{prefix}.PING count in [2,10]", f"got {pings}")
        crypto = [f for f in frames if f["type"] == "CRYPTO"]
        r.check(len(crypto) >= 2, f"{prefix}.CRYPTO frames >=2", f"got {len(crypto)}")
        pad_runs = [f["len"] for f in frames if f["type"] == "PADDING"]
        r.check(len(pad_runs) >= 1, f"{prefix}.padding spread into runs", f"got {pad_runs}")
    # First packet carries head + tail, second carries the middle.
    first_ranges = sorted(
        (f["offset"], f["offset"] + f["len"])
        for f in flight[0]["frames"]
        if f["type"] == "CRYPTO"
    )
    second_ranges = sorted(
        (f["offset"], f["offset"] + f["len"])
        for f in flight[1]["frames"]
        if f["type"] == "CRYPTO"
    )
    ch_len = d.get("crypto_stream_len", 0)
    first_data = sum(b - a for a, b in first_ranges)
    second_data = sum(b - a for a, b in second_ranges)
    head = first_ranges[0][0] == 0
    tail = any(b == ch_len for _, b in first_ranges)
    r.check(head and tail, "first packet carries ClientHello head and tail", f"ranges={first_ranges}")
    r.check(first_data + second_data == ch_len, "two packets cover full ClientHello", f"{first_data}+{second_data} vs {ch_len}")
    # Shredding splits the head into several frames; the covered prefix length
    # is the original first-frame length (55..=86).
    head_cover = 0
    for a, b in first_ranges:
        if a == head_cover:
            head_cover = b
        elif a > head_cover:
            break
    r.check(55 <= head_cover <= 86, "head coverage length in [55,86]", f"got {head_cover}")
    # Middle data lives in the second packet only.
    covered_by_second = set()
    for a, b in second_ranges:
        covered_by_second.update(range(a, b))
    first_gaps = []
    for a, b in first_ranges:
        first_gaps.extend(range(a, b))
    first_set = set(first_gaps)
    r.check(
        all(i in covered_by_second or i in first_set for i in range(ch_len)),
        "all ClientHello bytes covered by the first two datagrams",
    )


def check_client_hello(r: Report, d: dict[str, Any]) -> None:
    ch = d.get("client_hello")
    if not ch:
        r.check(False, "ClientHello parsed", str(d.get("client_hello_error")))
        return
    r.eq("CH.legacy_version", ch.get("legacy_version"), "0303")
    r.eq("CH.session_id_len", ch.get("session_id_len"), 0)
    r.eq("CH.compression_methods", ch.get("compression_methods"), [0])
    r.eq("CH.cipher_suites", ch.get("cipher_suites"), EXPECTED_CIPHER_SUITES)
    exts = ch.get("extensions", [])
    by_type: dict[int, dict[str, Any]] = {}
    duplicates = []
    for e in exts:
        if e["type"] in by_type:
            duplicates.append(hex(e["type"]))
        by_type[e["type"]] = e
    r.eq("CH.extension set", set(by_type), EXPECTED_EXTENSIONS)
    r.eq("CH.no duplicate extensions", duplicates, [])
    r.check(
        len(ch.get("extension_order", [])) == len(EXPECTED_EXTENSIONS),
        "CH.extension count",
        f"got {len(ch.get('extension_order', []))}",
    )

    def ext(t: int) -> dict[str, Any]:
        return by_type.get(t, {})

    sni = ext(0x0000).get("server_name")
    r.check(isinstance(sni, str) and len(sni) > 0, "SNI present", f"got {sni!r}")
    r.eq("ALPN", ext(0x0010).get("protocols"), EXPECTED_ALPN)
    r.eq("ALPS (0x44cd)", ext(0x44CD).get("protocols"), EXPECTED_ALPN)
    r.eq("compress_certificate", ext(0x001B).get("data_hex"), "020002")
    r.eq("supported_versions", ext(0x002B).get("versions"), [0x0304])
    r.eq("psk_key_exchange_modes", ext(0x002D).get("modes"), [1])
    r.eq("supported_groups", ext(0x000A).get("groups"), EXPECTED_GROUPS)
    r.eq("signature_algorithms", ext(0x000D).get("schemes"), EXPECTED_SIGALGS)
    shares = [(s["group"], s["len"]) for s in ext(0x0033).get("shares", [])]
    r.eq("key_shares", shares, EXPECTED_KEY_SHARES)
    r.eq("trust_anchors", ext(0xCA34).get("anchors"), EXPECTED_TRUST_ANCHORS)
    r.eq("trust_anchors len", ext(0xCA34).get("len"), 186)

    ech = ext(0xFE0D).get("ech")
    r.check(ech is not None, "ECH extension present")
    if ech:
        r.eq("ECH.ch_type", ech.get("ch_type"), 0)
        r.eq("ECH.kdf", ech.get("kdf"), 1)
        r.eq("ECH.aead", ech.get("aead"), 1)
        r.eq("ECH.enc_len", ech.get("enc_len"), 32)
        r.check(
            ech.get("payload_len") in ECH_PAYLOAD_LENS,
            "ECH.payload_len in {144,176,208,240}",
            f"got {ech.get('payload_len')}",
        )
        r.check(0 <= ech.get("config_id", -1) <= 255, "ECH.config_id byte")

    # ECH is shuffled like every other extension in Chrome; it must not be
    # pinned to the end (the normal rustls/PSK layout).
    order = ch.get("extension_order", [])
    if order:
        r.check(order[-1] != 0xFE0D or order[0] == 0xFE0D, "ECH not pinned last", f"order={[hex(x) for x in order]}")

    tp = ext(0x0039).get("transport_params")
    check_transport_params(r, tp)


def check_transport_params(r: Report, tp: dict[str, Any] | None) -> None:
    if not tp:
        r.check(False, "transport parameters parsed")
        return
    params = tp.get("params", [])
    ids = [p["id"] for p in params]
    grease = [p for p in params if p.get("name") == "GREASE"]
    r.eq("TP.param count", len(params), 13)
    r.check(len(grease) == 1, "TP.exactly one GREASE param", f"got {len(grease)}")
    non_grease = {p["id"] for p in params if p.get("name") != "GREASE"}
    r.eq("TP.param id set", non_grease, EXPECTED_TP_IDS)
    r.eq("TP.omitted ids absent", non_grease & OMITTED_TP_IDS, set())
    for p in params:
        name = p.get("name")
        if name == "GREASE":
            r.check(p["id"] % 31 == 27, "GREASE.id is 31*N+27", f"id={p['id']}")
            r.check(p["id"] >= 1 << 30, "GREASE.id uses full 8-byte varint", f"id={p['id']:#x}")
            r.check(0 <= p["len"] <= 15, "GREASE.value len in [0,15]", f"len={p['len']}")
        elif p["id"] == 0x0F:
            r.eq("TP.initial_source_connection_id", p.get("value_hex"), "")
        elif p["id"] == 0x3128:
            r.eq("TP.google_connection_options", p.get("value_ascii"), "ORIG")
        elif p["id"] == 0x11:
            r.eq("TP.version_information.chosen", p.get("chosen"), 1)
            avail = p.get("available", [])
            r.eq("TP.version_information.available len", len(avail), 2)
            r.check(1 in avail, "TP.version_information contains version 1", f"got {avail}")
            greases = [v for v in avail if v != 1]
            r.check(
                len(greases) == 1 and all(((v >> 24) & 0x0F) == 0x0A and ((v >> 16) & 0x0F) == 0x0A and ((v >> 8) & 0x0F) == 0x0A and (v & 0x0F) == 0x0A for v in greases),
                "TP.version_information includes a 0x?a?a?a?a GREASE version",
                f"got {[hex(v) for v in greases]}",
            )
        elif p["id"] in EXPECTED_TP_VALUES:
            r.eq(f"TP.{name}", p.get("value"), EXPECTED_TP_VALUES[p["id"]])

    # Random order: a 13-element permutation. We cannot prove randomness from a
    # single sample, but we can require it not to be the upstream canonical
    # order (which would indicate the shuffle was skipped).
    canonical = [0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0F, 0x11, 0x20, 0x3128]
    r.check(ids[: len(canonical)] != canonical, "TP.order is shuffled", f"order={[hex(x) for x in ids]}")


def check_capture(name: str, path: str) -> tuple[Report, dict[str, Any]]:
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    print(f"== {name}: {path}")
    r = Report(name)
    check_initial(r, d)
    check_client_hello(r, d)
    return r, d


def compare(official: dict[str, Any], candidate: dict[str, Any]) -> Report:
    r = Report("official-vs-candidate")
    print("== official vs candidate structural comparison")

    def ch(d: dict[str, Any]) -> dict[str, Any]:
        return d.get("client_hello", {})

    def ext(d: dict[str, Any], t: int) -> dict[str, Any]:
        for e in ch(d).get("extensions", []):
            if e["type"] == t:
                return e
        return {}

    oc, cc = ch(official), ch(candidate)
    r.eq("cipher_suites", cc.get("cipher_suites"), oc.get("cipher_suites"))
    r.eq("extension set", set(cc.get("extension_order", [])), set(oc.get("extension_order", [])))
    r.eq("session_id_len", cc.get("session_id_len"), oc.get("session_id_len"))
    for t, label in [
        (0x0000, "SNI"),
        (0x000A, "groups"),
        (0x000D, "sigalgs"),
        (0x0010, "ALPN"),
        (0x001B, "compress_cert"),
        (0x002B, "versions"),
        (0x002D, "psk_modes"),
        (0x0033, "key_shares"),
        (0x44CD, "ALPS"),
        (0xCA34, "trust_anchors"),
    ]:
        oe, ce = ext(official, t), ext(candidate, t)
        if t == 0x0033:
            ov = [(s["group"], s["len"]) for s in oe.get("shares", [])]
            cv = [(s["group"], s["len"]) for s in ce.get("shares", [])]
        elif t == 0x0000:
            ov, cv = oe.get("server_name"), ce.get("server_name")
        elif t == 0x0010 or t == 0x44CD:
            ov, cv = oe.get("protocols"), ce.get("protocols")
        elif t == 0x000A:
            ov, cv = oe.get("groups"), ce.get("groups")
        elif t == 0x000D:
            ov, cv = oe.get("schemes"), ce.get("schemes")
        elif t == 0x001B:
            ov, cv = oe.get("data_hex"), ce.get("data_hex")
        elif t == 0x002B:
            ov, cv = oe.get("versions"), ce.get("versions")
        elif t == 0x002D:
            ov, cv = oe.get("modes"), ce.get("modes")
        else:
            ov, cv = oe.get("anchors"), ce.get("anchors")
        r.eq(f"ext.{label}", cv, ov)

    oech, cech = ext(official, 0xFE0D).get("ech", {}), ext(candidate, 0xFE0D).get("ech", {})
    r.eq("ECH.kdf", cech.get("kdf"), oech.get("kdf"))
    r.eq("ECH.aead", cech.get("aead"), oech.get("aead"))
    r.eq("ECH.enc_len", cech.get("enc_len"), oech.get("enc_len"))
    r.check(
        cech.get("payload_len") in ECH_PAYLOAD_LENS and oech.get("payload_len") in ECH_PAYLOAD_LENS,
        "ECH payload lengths both in Chrome's set",
        f"official={oech.get('payload_len')} candidate={cech.get('payload_len')}",
    )
    # ECH config_id and payload_len are random; the length range differs.
    r.check(
        cech.get("inner_len_guess") is not None and oech.get("inner_len_guess") is not None,
        "ECH inner length present",
    )

    otp = ext(official, 0x0039).get("transport_params", {})
    ctp = ext(candidate, 0x0039).get("transport_params", {})
    op = {p["id"]: p for p in otp.get("params", []) if p.get("name") != "GREASE"}
    cp = {p["id"]: p for p in ctp.get("params", []) if p.get("name") != "GREASE"}
    r.eq("TP.id set", set(cp), set(op))
    for pid in sorted(set(op) & set(cp)):
        o, c = op[pid], cp[pid]
        if pid in EXPECTED_TP_VALUES:
            r.eq(f"TP[{o.get('name')}]", c.get("value"), o.get("value"))
        elif pid == 0x0F:
            r.eq("TP.initial_source_cid", c.get("value_hex"), o.get("value_hex"))
        elif pid == 0x3128:
            r.eq("TP.google_connection_options", c.get("value_ascii"), o.get("value_ascii"))
        elif pid == 0x11:
            r.eq("TP.version_information.chosen", c.get("chosen"), o.get("chosen"))

    # Initial packet structure: both should have 1250-byte datagrams, 8-byte
    # DCID, empty SCID and packet numbers starting at 1.
    of, cf = first_flight(official), first_flight(candidate)
    r.eq("initial datagram count", len(cf), len(of))
    for i in range(min(len(of), len(cf))):
        r.eq(f"datagram[{i}].size", cf[i].get("size"), of[i].get("size"))
        r.eq(f"datagram[{i}].dcid_len", cf[i].get("dcid_len"), of[i].get("dcid_len"))
        r.eq(f"datagram[{i}].scid_len", cf[i].get("scid_len"), of[i].get("scid_len"))
        r.eq(f"datagram[{i}].pn", cf[i].get("pn"), of[i].get("pn"))
        r.eq(f"datagram[{i}].header_len", cf[i].get("header_len"), of[i].get("header_len"))
    return r


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--official", action="append", default=[], help="official capture JSON (repeatable)")
    parser.add_argument("--candidate", action="append", default=[], help="candidate capture JSON (repeatable)")
    args = parser.parse_args()
    if not args.official or not args.candidate:
        parser.error("need at least one --official and one --candidate capture")

    reports: list[Report] = []
    officials: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    for i, path in enumerate(args.official):
        r, d = check_capture(f"official[{i}]", path)
        reports.append(r)
        officials.append(d)
    for i, path in enumerate(args.candidate):
        r, d = check_capture(f"candidate[{i}]", path)
        reports.append(r)
        candidates.append(d)
    for o in officials:
        for c in candidates:
            reports.append(compare(o, c))

    failed = sum(len(r.failures) for r in reports)
    checks = sum(r.checks for r in reports)
    print()
    if failed:
        print(f"FAILED: {failed} of {checks} structural checks failed")
        for r in reports:
            for f in r.failures:
                print(f"  [{r.title}] {f}")
        return 1
    print(f"PASS: all {checks} structural checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
