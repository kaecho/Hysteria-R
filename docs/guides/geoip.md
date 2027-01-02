# GeoIP / GeoSite in ACL

Hysteria-R supports v2fly-format GeoIP/GeoSite data files in the server ACL, along with legacy ACL `geoip:`/`geosite:` rules and expression ACL `geoip()`/`geosite()` matcher functions. Matching semantics align with Hysteria v2.14.2 (including `inverse_match`, `name@attr` attribute filtering, IPv4-mapped IPv6 handling, and the `geoip:private` fallback).

Since v0.4.0, when data file paths are not explicitly configured, the server **automatically downloads** `geoip.dat`/`geosite.dat` when rules reference Geo data and refreshes them periodically according to `acl.geoUpdateInterval`; local files can still be specified explicitly. For ACL rule syntax, outbounds, resolver, and sniffing, see [ACL, outbounds, DNS, and protocol sniffing](acl.md).

Example: [examples/geoip.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/geoip.yaml).

## Data files

Data files use the v2fly `geoip.dat` / `geosite.dat` format (protobuf `GeoIPList` / `GeoSiteList`, defined in upstream `extras/outbounds/acl/v2geo/v2geo.proto`), **not** sing-box JSON rule sets.

### Automatic download (default)

- When `acl.geoip`/`acl.geosite` are omitted and rules reference the corresponding data, the server downloads `geoip.dat`/`geosite.dat` from Loyalsoldier/v2ray-rules-dat into the current working directory at startup:
  - `https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat`
  - `https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat`
- The download URLs can be overridden with the `HYSTERIA_GEOIP_URL` and `HYSTERIA_GEOSITE_URL` environment variables (mirrors/intranet).
- A download is triggered when the file is missing, empty, unparseable, or its modification time is earlier than `acl.geoUpdateInterval` (default 7 days); downloads write to a temporary file first, then atomically rename after parsing and validation succeed; on failure, the existing file is kept and used.
- After server startup (`warm_geo`), the server loads/downloads the databases actually referenced by the rules and starts a background refresh job; if a refresh fails, the old rule set is kept and a warning is printed.
- `check --server` is offline validation: **it does not download over the network**; in automatic mode, missing databases are deferred until startup (validation passes); existing files are used for validation.

### Explicit paths (no automatic updates)

```yaml
acl:
  geoip: geoip.dat
  geosite: geosite.dat
```

- Explicitly specified paths are loaded as-is; a missing, empty, corrupted, or malformed file fails immediately in `check --server`/at startup; they are **not downloaded or refreshed automatically**, so update them yourself.
- Paths resolve relative to the server process working directory; absolute paths are also allowed.

### Manual download

```sh
# Loyalsoldier/v2ray-rules-dat (same source as automatic download)
curl -L -o geoip.dat   https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat
curl -L -o geosite.dat https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat

# Or v2fly release files
curl -L -o geoip.dat https://github.com/v2fly/geoip/releases/latest/download/geoip.dat
curl -L -o geosite.dat https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat
```

- The repository **does not bundle** `.dat` files (root `geoip.dat`/`geosite.dat` are in `.gitignore`); Loyalsoldier's current release files are about 17 MB (GeoIP) + 13 MB (GeoSite), and initial load time and memory grow with file size.
- Startup/`check --server` parses and validates the **entire** data file (all GeoIP CIDRs, all GeoSite domains and attributes); only regexes are compiled when rules reference the corresponding site. A missing, empty (0-byte), corrupted, or malformed file produces an error that includes the path.
- `geoip:private` is an exception: when `geoip.dat` is not configured/downloaded, or the database has no `PRIVATE` entry, the built-in private range list is used (see below).

## Server configuration

```yaml
acl:
  geoip: geoip.dat          # Optional; omitted = automatic download (when referenced by rules)
  geosite: geosite.dat      # Optional; omitted = automatic download (when referenced by rules)
  geoUpdateInterval: 168h   # Refresh interval for automatically downloaded databases; defaults to 7 days; 0 means the default
  inline:                   # Or acl.file / acl.rules / acl.rulesFile (the four are mutually exclusive)
    - reject(geoip:private)
    - reject(geosite:category-ads-all)
    - reject(geosite:google@ads)
    - direct(geosite:cn, tcp/443)
    - reject(geoip:cn)
    - direct(all)
```

Expression ACL syntax (equivalent to legacy):

```yaml
acl:
  rules:
    - outbound: reject
      match: 'geoip("private")'
    - outbound: reject
      match: 'geosite("category-ads-all")'
    - outbound: reject
      match: 'geosite("google@ads")'
    - outbound: direct
      match: 'geosite("cn") && proto == "tcp" && dst.port == 443'
    - outbound: reject
      match: 'geoip("cn")'
    - outbound: direct
      match: 'true'
```

- `acl.geoip` and `acl.geosite` can be used with any ACL rule source; rule sources are mutually exclusive (`file`/`inline`/`rules`/`rulesFile`).
- Rules are matched in order, and the **first match wins**; when nothing matches, the default is direct. For whitelist scenarios, end with `reject(all)` / `match: 'true'`.
- Data files and all rules are loaded and validated at startup; `hysteria-r check --server -c server.yaml` can validate offline; `hysteria-r acl test` runs `warm_geo` following the server flow (which may trigger automatic download).
- If only `acl.geoip`/`acl.geosite` are configured but no rule references them, explicit paths are still loaded and validated; automatic paths do not download unreferenced databases.

## Rule syntax

### Legacy rules

```text
outbound(address)
outbound(address, proto/port)
outbound(address, proto/port, rewrite_address)
```

- `outbound`: `direct`, `default`, `reject`, or a custom outbound name.
- Geo forms of `address`:
  - `geoip:<code>`: country/region code (case-insensitive), such as `geoip:cn`, `geoip:us`, `geoip:private`; attributes are not supported (`geoip:cn@xx` is an error).
  - `geosite:<name>[@attr...]`: GeoSite category name, such as `geosite:google`, `geosite:cn`, `geosite:category-ads-all`; multiple `@attr` values may be stacked and mean boolean attribute AND, e.g. `geosite:google@cn@ads`.
- `proto/port`: `tcp`, `udp`, `*`; the port can be `80`, `80-90`, `*`. When omitted, all protocols and ports match.
- The third parameter (destination IP rewrite) only supports non-geo `direct`/`default` rules; `geoip:`/`geosite:` rules and legacy rewrites are mutually exclusive.
- Case: actions, protocols, addresses, and `@attr` are lowercased; domain matching is case-insensitive and ignores trailing dots.

### Expression matcher functions

| Form | Semantics |
| --- | --- |
| `geoip("cn")` | Matches whether the resolved IPv4/IPv6 of the destination belongs to `cn` |
| `geoip("private", client.ip)` | Explicitly matches `client.ip` (the second argument may be a string, `dst`, or `$env`) |
| `geosite("google")` | Matches whether the destination domain belongs to `google` |
| `geosite("google@ads")` | With `@attr` attribute filtering (AND) |
| `geosite("cn", dst.host)` | Explicitly matches the given hostname |
| `legacy("geoip:cn")` / `legacy("geosite:cn@ads")` | Uses legacy address syntax |

Expression rules can also freely combine `geoip()`/`geosite()` with conditions such as `proto`, `dst.port`, `auth.id`, and `client.ip`, and can set `hijack` (IP rewrite)—`hijack` is an expression rule field and is not mutually exclusive with Geo matching. The third-parameter rewrite in legacy rules keeps the old restrictions (only non-geo `direct`/`default`).

## Matching semantics

### GeoIP

- Each entry in the data file contains a number of IPv4/IPv6 CIDRs and an optional `inverse_match` flag; when `inverse_match: true`, addresses not in the list are considered matches.
- When the client requests a domain, the server first resolves it via `resolver` and then checks rules against the resolved IPv4/IPv6: `geoip()`/`geoip:` match the resolution result. The server pipeline matches the first rule against the request as a whole (a single request carries both the resolved IPv4 and IPv6; a selected `reject` rejects the entire request); the compatibility interface `Policy::resolve` still retains the old per-address filtering semantics (for library calls/old tests).
- IPv4-mapped IPv6 addresses (such as `::ffff:1.2.3.4`) are matched as IPv4.
- When `geoip.dat` is not configured/downloaded, `geoip:private` falls back to the built-in list: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/3`, `::/127`, `fc00::/7`, `fe80::/10`, `ff00::/8`.
- When `acl.geoip` is configured but the database has no `PRIVATE` entry, `geoip:private` still uses the built-in list above.
- Other `geoip:` codes report `GeoIP database not available; configure acl.geoip` when there is no database (in automatic mode, it is downloaded at startup); when the database lacks the code, they report `GeoIP country code ... not found in ...`.

### GeoSite

- Domain entries in the data have four match types:
  - `Full`: exact domain match;
  - `RootDomain`: matches the domain itself and all its subdomains (`example.com` and `a.example.com`);
  - `Plain`: substring match (e.g. `google` matches `google.com`, `mygoogle.example`);
  - `Regex`: regex match (RE2-style; on the Rust side it uses the `regex` crate, unanchored, consistent with the search semantics of Go `regexp`).
- Domain comparison is case-insensitive and ignores trailing dots.
- `@attr` filtering is boolean attribute AND: `geosite:google@cn` matches only entries with the `cn` attribute; `geosite:google@cn@ads` requires both `cn` and `ads`. In the data, attribute values of `false`/`0` are treated as absent, while `true`/non-zero/no value are treated as present. `@!cn` matches the literal attribute key `!cn` (this attribute exists in v2fly data).
- GeoSite matches only the **destination domain**; if the client connects directly to an IP literal, GeoSite rules usually do not match (IP literals are not reverse-resolved). Protocol sniffing (`sniff`) can be used to recover the domain from HTTP `Host`/TLS/QUIC SNI before matching.
- Unknown site names report `GeoSite name ... not found ...`; referencing an invalid regex reports `invalid GeoSite regex` at load time.

## Complete example

```yaml
# Based on examples/geoip.yaml (explicit paths: download the files first, or remove the geoip/geosite lines to use automatic download)
listen: 127.0.0.1:8443
tls:
  cert: server.crt
  key: server.key
auth:
  type: userpass
  userpass:
    demo: replace-me
acl:
  geoip: geoip.dat
  geosite: geosite.dat
  inline:
    - reject(geoip:private)
    - reject(geosite:category-ads-all)
    - reject(geosite:google@ads)
    - direct(geosite:cn, tcp/443)
    - direct(geosite:cn, tcp/80)
    - reject(geoip:cn)
    - direct(all)
```

Verification:

```sh
./target/release/hysteria-r cert --host localhost
./target/release/hysteria-r check --server -c examples/geoip.yaml

# Simulate a request (loads/downloads Geo data)
./target/release/hysteria-r acl test -c examples/geoip.yaml 8.8.8.8:443 --ipv4 8.8.8.8
```

When the data files have not been downloaded, `check --server` reports `loading acl.geoip ... reading GeoIP database geoip.dat ... No such file or directory` for an explicit `acl.geoip: geoip.dat` (expected behavior); after removing the explicit `geoip`/`geosite` paths, automatic download is used (`check` is offline and does not download; the download happens at startup).

## Errors and limitations

- **Data file errors**: missing or unreadable files report `loading acl.geoip ... reading GeoIP database ...`; empty files report `GeoIP database <path> is empty` (likewise for GeoSite); corrupted/malformed files report `parsing GeoIP database ...` or `parsing GeoSite database ...`; unknown countries/sites and invalid rules include `ACL line N` / `rules[i]` hints.
- **Automatic download requires network access**: it accesses `cdn.jsdelivr.net` by default; on offline/restricted networks, provide the files and configure explicit paths, or set `HYSTERIA_GEOIP_URL`/`HYSTERIA_GEOSITE_URL` mirrors. In automatic mode, `check` does not use the network; the actual download happens when `server` starts or during `acl test`.
- **Explicit paths are not updated**: explicit `acl.geoip`/`acl.geosite` are not refreshed automatically; to update, replace the files and restart, or switch to automatic mode.
- **Data size**: the full databases are about 30 MB; initial parse/load time and memory grow with file size; background refresh re-parses and atomically replaces the rule set.
- **Rules and rewriting**: legacy `geoip:`/`geosite:` cannot be combined with the third parameter (IP rewrite); expression rules can rewrite IPs with the `hijack` field.
- **Regex compatibility**: regexes in the data are compiled with Rust `regex` syntax; a few Go/RE2 features (such as backreferences) are unsupported and produce errors at startup/`check` when the corresponding site is referenced, rather than being silently skipped.
- **GeoSite and IP targets**: GeoSite matches only the destination domain; IP literals are not reverse-resolved; enable `sniff` when necessary.
- **No offline fallback beyond `geoip:private`**: other than `private`, any `geoip:` rule reports an error when no data file is configured (automatic mode attempts a download).
- **Rule order matters**: the first match wins; the ordering of `reject` and `direct` directly affects the result, so placing `reject` first and `direct(all)` last is recommended.

## Tests

```sh
cargo test --release --locked --test acl_geo -- --nocapture
cargo test --release --locked --test acl_expr -- --nocapture
```

- `tests/acl_geo.rs` **10 passed**: GeoIP parsing/matching and protocol ports, GeoSite matching (Full/RootDomain/Plain/Regex), IPv4-mapped, `@attr`, `inverse_match`, `geoip:private` fallback, missing/corrupted/empty data and invalid rules, rewrite mutual exclusion, `check --server`.
- `tests/acl_expr.rs` **19 passed**: expression and legacy consistency, `geoip("private", client.ip)`/`geosite("test")` expression matching, `rulesFile`, `acl translate`/`acl test`, Geo automatic download and offline validation (mock HTTP), errors for explicitly missing files, etc.
- The library unit test `parses_upstream_v2fly_databases` is `#[ignore]` and requires v2fly data files under `/tmp/hysteria-upstream` (runnable with `cargo test --release --locked --lib -- --ignored`).
- Official v2.14.2 comparison: `acl translate` and `acl test` outputs are byte-for-byte identical to the official output on the tested cases (see `tests/acl_expr.rs::acl_translate_matches_official_output`, `acl_test_api_matches_official_format`).
