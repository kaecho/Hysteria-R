# ChromeParrot (QUIC fingerprint mimicry)

ChromeParrot makes the client's QUIC/TLS handshake structurally resemble a Google Chrome QUIC connection. Upstream Hysteria v2.14.2 enables this behavior by default; ChromeParrot is likewise **enabled by default** in Hysteria-R's client, which adjusts QUIC transport parameters, the Initial packet layout, and the TLS ClientHello to match the official ChromeParrot structure. The server does not need to (and does not) mimic Chrome, and can accept both Chrome-fingerprint and ordinary Quinn/rustls clients at the same time.

To disable this behavior, set:

```yaml
quic:
  disableChromeParrot: true
```

Example: [examples/chrome-parrot.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/chrome-parrot.yaml) (a client configuration that explicitly disables ChromeParrot).

## Scope of mimicry

When `quic.disableChromeParrot` is `false` (the default), the client enables the following behaviors:

### QUIC transport parameters and Initial packets

- Transport parameter values are fixed to Chrome's values:
  - `max_idle_timeout = 30000` ms, `max_udp_payload_size = 1472`;
  - `initial_max_data = 15728640`, three `initial_max_stream_data_* = 6291456`;
  - `initial_max_streams_bidi = 100`, `initial_max_streams_uni = 103`, `max_datagram_frame_size = 65536`;
  - it omits `ack_delay_exponent`, `max_ack_delay`, `disable_active_migration`, and `active_connection_id_limit`;
  - it includes `version_information` (0x11, chosen=1 with a GREASE version) and `google_connection_options` (0x3128, value `ORIG`);
  - it additionally includes one GREASE transport parameter (large reserved ID, random length ≤15, ID satisfying `31*N+27`); parameter order is randomized.
- The client source connection ID has length 0, and the Initial DCID is 8 bytes; packet numbers start at 1 (not 0); Initial datagrams are padded to 1250 bytes; CRYPTO data is chaos-protected (shuffled with PING/PADDING); multiple QUIC packets are not coalesced into one datagram.
- QUIC fixed-bit greasing is not performed.
- **No ECN marking (v0.4.2, aligned with upstream v2.14.2 / quic-go v0.67.0)**: ChromeParrot client outbound packets do not set ECN (`sending_ecn = false` after connection establishment and path migration); ordinary clients with `quic.disableChromeParrot: true` still send ECT(0). The server is unaffected and still handles QUIC ECN normally.
- **Receive window**: transport parameters always advertise Chrome's initial window (`initial_max_data = 15728640`, `initial_max_stream_data_* = 6291456`); the local effective receive window is `max(configured maxStreamReceiveWindow/maxConnReceiveWindow, Chrome initial value)`, and after the application reads, it is grown to the configured cap via `MAX_DATA`/`MAX_STREAM_DATA` (matching quic-go's `max(config, initial)` autotuning cap). The flow-control update threshold also takes the advertised initial credit into account (`min(effective window/8, initial credit/2)`), so configuring max windows at values far larger than the initial credit, such as 80/160 MB, will not stall before the peer exhausts its initial allowance.
- **Stream reassembly gap limit**: quinn-proto's stream reassembly limit is 20,000 non-contiguous fragments (aligned with quic-go's `MaxStreamFrameSorterGaps`); a 1,024 anti-DoS cap is still retained for abnormal traffic whose average fragment size is too small. On high-loss/high-BDP paths, the old 1,024 limit no longer falsely triggers `too many gaps in stream buffer` disconnects.

### TLS ClientHello

- Cipher suites are fixed to `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` (0x1301/0x1302/0x1303).
- The supported_groups order is `X25519MLKEM768`, `X25519`, `secp256r1`, `secp384r1` (0x11EC/0x001D/0x0017/0x0018); key_share sends `X25519MLKEM768` (1216 bytes) and `X25519` (32 bytes).
- The signature algorithms list uses Chrome's order: `0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201`.
- Extension set: SNI, supported_groups, signature_algorithms, ALPN (`h3`), compress_certificate (brotli, `02 00 02`), supported_versions (TLS 1.3 only), psk_key_exchange_modes (DHE), key_share, quic_transport_parameters, ALPS (0x44CD, `h3`), trust_anchors (0xCA34, Chrome's 28 fixed anchors), ECH (0xFE0D, real ECH or GREASE ECH); extension order is randomized.
- Session resumption and 0-RTT early data are disabled (matching upstream ChromeParrot); `legacy_version = 0x0303`, empty session_id.
- When `tls.ech` is configured, real ECH is sent; otherwise a Chrome-shaped GREASE ECH is sent.

## Comparison with official v2.14.2

Hysteria-R's structural checks align item by item with the official capture results (see [tools/compare_fingerprint.py](https://github.com/kaecho/Hysteria-R/blob/main/tools/compare_fingerprint.py) and [tests/chrome_parrot.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/chrome_parrot.rs)):

- `tools/fixtures/official_chrome_parrot.json` / `rust_chrome_parrot.json`: ordinary ChromeParrot clients;
- `tools/fixtures/official_chrome_parrot_ech.json` / `rust_chrome_parrot_ech.json`: ChromeParrot clients with ECH enabled;
- `tools/fixtures/rust_disable_chrome_parrot.json`: the ordinary Quinn/rustls fallback with `disableChromeParrot: true` (1200-byte Initial, non-zero CID, no ALPS/trust_anchors/ECH extensions).

The comparison covers: Initial datagram count/size/DCID/SCID/packet numbers/header length, frame types (PING/CRYPTO/PADDING), ClientHello cipher suites/extension set/groups/signature algorithms/key_share/ALPN/ALPS/compress_certificate/supported_versions/psk modes/trust anchors, transport parameter ID set and fixed values, GREASE parameters and version_information, and `google_connection_options`. Random values (DCID, key share, GREASE ID, extension order, ECH payload length, transport parameter GREASE length) differ on each connection and are not required to match byte-for-byte.

### Known differences

- Only the **client handshake** is mimicked; the server does not mimic Chrome's ServerHello/transport parameters, and the server still accepts ordinary clients.
- Only the Hysteria handshake over QUIC is covered; Hysteria has no TLS/TCP client entry point, so TCP ClientHello fingerprints are not involved.
- Session resumption and early data are disabled (upstream ChromeParrot does the same), so reconnections do not reuse the TLS session.
- The fingerprint structure aligns with the Chrome version mimicked by upstream v2.14.2 / its quic-go fork; the v2.14.2 fingerprint improvement (clients do not send ECN marks) does not affect the QUIC payload or ClientHello structure; future Chrome handshake structure changes will not be followed automatically.
- Random values, extension order, and GREASE values will not be byte-for-byte identical to the official implementation; the real key material and ECHConfig for `ECH` are determined by configuration.

## Relationship to other features

- **ECH**: ChromeParrot and real ECH can be used together; the ECH+ChromeParrot combinations between official client/server and Rust client/server are all interoperable (see [ECH](ech.md)).
- **`disableChromeParrot: true`**: falls back to the ordinary Quinn/rustls handshake (1200-byte Initial, non-zero CID, no Chrome-specific extensions), interoperable with official clients/servers that disable ChromeParrot.
- **Mimic**: Mimic disguises UDP flows as TCP connections at the kernel eBPF layer and is independent of ChromeParrot; enabling both together is not covered by automated tests.
- **Port hopping / Gecko / Realms / transparent proxy**: these only affect layers above QUIC or the UDP routing layer and do not change ChromeParrot's handshake structure; ChromeParrot is enabled by default, so the port hopping, Gecko, and ECH interoperability tests actually also cover ChromeParrot combinations; ECH+ChromeParrot additionally has dedicated fingerprint-level tests.
- **UDP behavior of the official client with ChromeParrot disabled (fixed in v0.4.0)**: when `quic.disableChromeParrot: true`, the official client does not advertise QUIC DATAGRAM capability (`OmitMaxDatagramFrameSize`), and the upstream server assumes 1200 bytes via `AssumePeerMaxDatagramFrameSize`; the Rust server likewise assumes 1200 bytes for peers that do not advertise this parameter in v0.4.0, so both TCP and UDP forward normally when the official client sets `disableChromeParrot: true` (covered by the bidirectional TCP+UDP case in `interop_v04`).

## Tools and verification

```sh
# Structural check: run the Rust-side fingerprint tests (includes official fixtures comparison; no official binary needed)
cargo test --release --locked --test chrome_parrot -- --nocapture

# Official v2.14.2 interop (4 ignored tests; requires HYSTERIA_OFFICIAL)
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 \
  cargo test --release --locked --test chrome_parrot -- --ignored --nocapture

# Re-capture and compare (example; {port} is substituted by the tool)
python3 tools/capture_initial.py --out tools/fixtures/official_chrome_parrot.json \
  --write-config /tmp/official-client.yaml \
  --config 'server: 127.0.0.1:{port}
auth: test
tls:
  sni: localhost
  insecure: true
' --spawn "/tmp/hysteria-official client -c /tmp/official-client.yaml"
python3 tools/capture_initial.py --out tools/fixtures/rust_chrome_parrot.json \
  --write-config /tmp/rust-client.yaml \
  --config 'server: 127.0.0.1:{port}
auth: test
tls:
  sni: localhost
  insecure: true
' --spawn "target/release/hysteria-r client -c /tmp/rust-client.yaml"
python3 tools/compare_fingerprint.py \
  --official tools/fixtures/official_chrome_parrot.json \
  --candidate tools/fixtures/rust_chrome_parrot.json
```

Measured locally (v0.4.2; the official binary is `/tmp/hysteria-official-v2.14.2` built from `app/v2.14.2`):

- `tests/chrome_parrot.rs` regular **5 passed** (Initial wire shape, Rust server round trip, ECH+Chrome round trip, fixtures structural comparison, fallback with ChromeParrot disabled); official interop **4 passed** (official Chrome client → Rust server (default/ChromeParrot disabled), Rust Chrome client → official server (default/disabled), ECH+ChromeParrot both directions).
- The library unit test `chrome::tests::chrome_parrot_client_sends_no_ecn_marks` records the actual outbound `Transmit.ecn`: all `None` for ChromeParrot clients, with ECT(0) for `disableChromeParrot: true`; the vendored `quinn-proto` test `chrome_parrot_client_disables_ecn` also verifies `using_ecn()`.
- `tests/interop_v04.rs::chrome_parrot_modes_tcp_udp_forwarding` further verifies that bidirectional TCP 64 KiB and UDP (32 B / 3000 B fragmented) pass in both default and `disableChromeParrot: true` modes (`interop_v04` is ignored and requires the official binary).
- `tools/compare_fingerprint.py` passes all structural checks on the official/candidate fixtures (`PASS: all ... structural checks passed`).

## Limitations

- Client handshake fingerprint only; browser features beyond Chrome's HTTP/2 and TLS extension behavior (such as TLS session tickets, HTTP cache, UA, etc.) are not mimicked.
- Matching any Chrome version or any DPI rule is not guaranteed; DPI that checks other characteristics (packet timing, traffic patterns, QUIC version negotiation details) may still identify the traffic.
- With ChromeParrot disabled, the fingerprint is ordinary Quinn/rustls, which also differs from the ordinary quic-go fingerprint when official ChromeParrot is disabled; keep it enabled when consistency with the official default client is required.
- Session resumption/0-RTT is disabled, so frequent reconnections incur an extra full handshake.
- There is no direct conflict with server-side `masquerade`, ACME, TUN, transparent proxy, etc., but combined behavior has not been individually verified at the fingerprint level.
