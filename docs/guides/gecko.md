# Gecko obfuscation

Gecko is Hysteria 2's experimental obfuscation layer (provided by upstream since v2.9.2). Building on [Salamander](https://v2.hysteria.network/docs/advanced/Full-Client-Config/#obfuscation), it further randomizes the packet sizes of the QUIC handshake: Salamander turns each UDP datagram into featureless random bytes, while Gecko splits QUIC long-header (handshake) packets into 2–8 fragments of random size with random padding, leaving short-header (data) packets unchanged. It is designed to counter DPI that fingerprints handshake packet sizes statistically.

Hysteria-R's Gecko implementation matches the upstream v2.14.2 wire format; both client and server are implemented and have completed bidirectional interoperability (see the [compatibility record](../reference/compatibility.md)). Gecko does not perform TLS identity verification; TLS certificate validation and authentication are still handled by upper layers.

Examples: [examples/gecko.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/gecko.yaml) (client) and [examples/gecko-server.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/gecko-server.yaml) (server).

## Configuration

The client and server use the same structure, and `password` must match:

```yaml
# Client
obfs:
  type: gecko
  gecko:
    password: "replace-with-a-strong-password"
    minPacketSize: 512    # Optional, default 512
    maxPacketSize: 1200   # Optional, default 1200
```

```yaml
# Server
obfs:
  type: gecko
  gecko:
    password: "replace-with-a-strong-password"
    minPacketSize: 512
    maxPacketSize: 1200
```

Fields and validation:

| Field | Default | Constraints |
| --- | --- | --- |
| `obfs.type` | None | `gecko`, `salamander`, or `plain` (omitting `obfs` is also accepted) |
| `obfs.gecko.password` | None | Required, at least 4 bytes; must match on both ends |
| `obfs.gecko.minPacketSize` | `512` | Must be `> 0` and `minPacketSize <= maxPacketSize` |
| `obfs.gecko.maxPacketSize` | `1200` | Must be `<= 2048` |

If `obfs.type: gecko` is set but `obfs.gecko` is missing, the password is too short, or the range is invalid, `check`/startup reports an error. `minPacketSize`/`maxPacketSize` govern sender behavior; the receiver can decode any valid fragment (reassembly limit per packet is 4096 bytes); configuring the same range on both ends is still recommended for troubleshooting and consistency.

### Share URI

`hysteria-r share` writes `obfs=gecko&obfs-password=...` into the URI, but **does not include** `minPacketSize`/`maxPacketSize`; if the importing side does not configure them, the defaults 512/1200 are used. The URI contains the obfuscation password and should be treated as sensitive.

## Wire format and behavior

Gecko wraps an additional framing layer around Salamander. Each QUIC long-header packet (the high bit of the first byte is 1) is split into `2..=8` fragments; each fragment is sent with the following frame header and then salted and obfuscated by Salamander:

| Offset | Length | Meaning |
| --- | ---: | --- |
| 0 | 1 | Fixed `0x80` (fragment marker) |
| 1 | 1 | `msgID`, shared by fragments of the same original packet and incremented by the sender |
| 2 | 1 | High 4 bits `chunkIdx`, low 4 bits `totalChunks` |
| 3 | 2 | `padLen` (big-endian u16) |
| 5 | `padLen` | Random padding bytes, ignored by the receiver |
| 5+`padLen` | Remaining | Fragment payload |

The sender tries to keep each UDP datagram (including the 8-byte Salamander salt) within `[minPacketSize, maxPacketSize]`; if a fragment already exceeds the limit, no padding is added. Short-header packets (the high bit of the first byte is 0) are passed directly to Salamander without splitting.

Receiver behavior:

- Reassembles by `(source address, msgID)`; fragments may arrive out of order, and duplicate fragments or fragments with `chunkIdx >= totalChunks` are dropped.
- Reassembly entries live for 8 seconds; there are at most 4096 pending reassembly entries globally, at most 8 per source, and at most 4096 bytes per reassembled original packet; the delivery queue holds at most 1024 datagrams. When a limit is exceeded, the oldest entries/datagrams are dropped to prevent memory exhaustion via amplification attacks.
- Invalid frames (too short, `totalChunks` outside 2–8, `padLen` out of range, index out of range, etc.) are dropped silently without disconnecting.
- Fragment frames and short-header packets are distinguished by the `0x80` bit of the first byte: the sender fragments only QUIC long-header packets whose first byte's high bit is 1, and the receiver parses frames whose high bit is 1 as fragments and passes everything else to Quinn as ordinary packets.

## Relationship with other features

- **Port hopping**: The Gecko layer wraps the hopping socket, so they can be stacked in the implementation (each fragment is still sent on the current port). Verified: Rust client (Gecko + port range) → official server with TCP passing before/after hopping under netns `REDIRECT`; `interop_netops` also verified the official Gecko server (port range + auto firewall) + Rust client (Gecko + port hopping + transparent `autoFirewall`) combination.
- **ECH**: ECH encrypts only the SNI in the TLS ClientHello; once Gecko is enabled, the entire connection no longer exhibits standard QUIC characteristics, and the official documentation considers that ECH brings no additional benefit. The two can be configured together, but the combination has not been separately verified by automated tests.
- **ChromeParrot**: ChromeParrot modifies the QUIC/TLS handshake structure, while Gecko modifies UDP fragmentation/padding; the two can be configured together (ChromeParrot is enabled by default, and the Gecko interoperability tests actually already cover the default ChromeParrot path), but no fingerprint-level combination verification has been done.
- **Mimic**: Mimic disguises UDP flows as TCP at the kernel eBPF layer; it is independent of Gecko and can be configured together, but has not been verified by automated tests. Mimic is mutually exclusive with port hopping/Realms (see [Mimic](mimic.md)).
- **Transparent proxy**: `tests/transparent.rs::transparent_gecko_end_to_end` verifies end-to-end TCP/UDP for transparent TProxy (`autoFirewall`) + Gecko; `interop_netops` verifies the official Gecko server + port range + transparent proxy combination.
- **TUN / Realms**: Gecko can be configured together with TUN and Realms (Gecko under Realms has been verified by `tests/realm.rs::rust_client_server_with_obfs`), but the TUN combination is unverified.
- **Salamander**: The two are mutually exclusive; `obfs.type` can select only one. When passwords differ or types do not match, the connection times out/fails, typically appearing as if the server were not running.
- **Server**: Both the Rust server and the official server support Gecko; bidirectional interoperability between the Rust client and official client has been measured (TCP, UDP, including 3000-byte UDP fragmentation).

## Verification

```sh
./target/release/hysteria-r cert --host localhost
./target/release/hysteria-r check --server -c examples/gecko-server.yaml
./target/release/hysteria-r check -c examples/gecko.yaml
./target/release/hysteria-r server -c examples/gecko-server.yaml
./target/release/hysteria-r client -c examples/gecko.yaml
```

In-process tests cover bidirectional TCP/UDP transfer under Gecko:

```sh
cargo test --release --locked --test features -- --nocapture
```

For interoperability tests with official v2.14.2, see [tests/interop.rs](https://github.com/kaecho/Hysteria-R/blob/main/tests/interop.rs) and the [compatibility record](../reference/compatibility.md).

## Limitations

- Upstream marks Gecko as experimental; Hysteria-R's frame handling and parameter ranges are implemented according to v2.14.2 and are not guaranteed to interoperate with earlier or future versions.
- Only QUIC long-header (handshake) packets are fragmented; short-header data packets are only obfuscated by Salamander. It does not disguise traffic as TCP and does not change the QUIC version or ALPN.
- No per-packet debug output is provided for `obfs.gecko`; when troubleshooting, first check the password, type, and version on both ends.
- If the network blocks UDP entirely, Gecko cannot help; if DPI inspects TCP appearance or QUIC handshake fingerprints, consider [Mimic](mimic.md) or [ChromeParrot](chrome-parrot.md) (their combinations with Gecko have not been verified end to end).
