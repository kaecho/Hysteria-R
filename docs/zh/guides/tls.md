# TLS、SNI Guard 与证书热更新

本文说明服务端 TLS 证书配置、SNI Guard（`tls.sniGuard`）与静态证书热更新，以及客户端 TLS 校验选项。ECH 见 [ECH](ech.md)，ACME 自动证书见 [ACME](acme.md)，完整字段见[配置说明](../reference/configuration.md)。

## 服务端 TLS 配置

```yaml
tls:
  cert: server.crt          # 静态证书链（PEM）
  key: server.key           # 私钥（PEM）；与 cert 必须匹配
  clientCA: client-ca.crt   # 可选：启用 mTLS，校验客户端证书
  sniGuard: dns-san         # 可选：dns-san（默认）/ strict / disable
```

- `tls.cert` 与 `tls.key` 在未配置 `acme` 时必填；配置 `acme` 时二者必须为空（见 [ACME](acme.md)）。
- 证书在 `Server::bind` 时加载并校验（PEM、私钥类型、证书与私钥匹配）；`check --server` 也会校验静态证书。
- 支持 ECDSA/RSA/Ed25519 等 rustls/AWS-LC 支持的私钥类型；证书链按 PEM 顺序加载。
- `tls.clientCA` 启用 mTLS：客户端必须提供由该 CA 签发的客户端证书（`tls.clientCertificate`/`tls.clientKey`）。mTLS 与 ACME、ECH 可共存。
- 配置 `acme` 时不再读取 `tls.cert`/`tls.key`，证书由 ACME resolver 动态提供（含续期）；`tls.clientCA` 与 `tls.sniGuard` 仍生效。

## SNI Guard（`tls.sniGuard`）

SNI Guard 在 TLS 握手阶段检查客户端 `ClientHello` 的 SNI 是否被服务端证书覆盖，不匹配时拒绝握手（记录 `sni guard rejected connection: ...`）。上游 Hysteria v2.14.2 默认把未设置/空值当作 `dns-san`；Hysteria-R 从 v0.4.0 起保持相同默认值，YAML 键为 camelCase 的 `sniGuard`。

| 取值 | 行为 |
| --- | --- |
| `dns-san`（默认；空值等价） | 读取证书的 DNS SAN。若证书**没有任何 DNS SAN**（例如纯 IP 证书），直接放行；否则要求 SNI 存在且匹配某个 DNS SAN |
| `strict` | 始终要求 SNI 存在且匹配证书 SAN（DNS 或 IP SAN）；即使证书没有 DNS SAN 也不放行 |
| `disable` | 不做 SNI 检查（上游 `disable`） |

匹配规则：

- SNI 与 SAN 均不区分大小写，忽略末尾的点；通配符证书 `*.example.com` 只匹配恰好一个最左标签（`a.example.com` 匹配，`a.b.example.com` 与 `example.com` 不匹配，遵循 RFC 6125 语义）。
- 若 SNI 是 IP 字面量，会与证书的 IP SAN 比较；IPv4-mapped IPv6（`::ffff:1.2.3.4`）可匹配 IPv4 SAN。
- 支持多 SAN 证书；匹配任一 SAN 即通过。

**无 SNI 的连接**：`dns-san` 与 `strict` 都会拒绝没有 SNI 的 `ClientHello`（`sni guard: missing SNI`）。上游在无 SNI 时会回退到连接的本机 IP 做匹配；rustls 的证书 resolver 无法获知连接本地地址，因此 Hysteria-R 选择拒绝。IP 直连、无 SNI 客户端或需要允许任意 SNI 的场景请显式设置 `sniGuard: disable`。

**作用范围**：

- 静态证书（`tls.cert`/`tls.key`）、ACME 动态证书与 `masquerade.listenHTTPS` 共用同一个带 Guard 的 resolver，均受 `sniGuard` 约束。
- `masquerade.listenHTTP`（明文 HTTP）与 QUIC 上的普通 HTTP/3 伪装请求不经过 SNI Guard；QUIC 的 TLS 握手由 Guard 检查。
- 客户端不需要配置 `sniGuard`；客户端仍按 `tls.sni` 做证书名称验证。

**与自签/回环测试的关系**：默认 `dns-san` 下，服务端证书需覆盖客户端使用的 `tls.sni`。`hysteria-r cert --host localhost` 生成的证书含 `localhost` DNS SAN；客户端 `tls.sni: localhost` 可正常通过。若测试客户端使用 `tls.insecure: true` 并故意发送不匹配的 SNI，服务端默认会拒绝，需要 `sniGuard: disable` 才能连接。

## 静态证书热更新

使用静态 `tls.cert`/`tls.key`（未启用 `acme`）时，服务端会在每次 TLS 握手时检查两个文件的修改时间：

- 文件未变化：直接使用缓存证书，无额外 I/O 开销（仅 `metadata`）。
- 任一文件 mtime 变化：重新读取并校验整条证书链、私钥及二者匹配；校验通过后原子替换缓存，新握手立即使用新证书，**无需重启**；旧连接不受影响。
- 重载失败（文件暂时缺失、写入一半、私钥无效、证书/私钥不匹配等）：记录 `certificate reload failed (...): ...; keeping previous certificate`，继续使用上一张有效证书；文件恢复有效后下一次握手自动重载成功。
- 由于证书与私钥分两个文件写入，轮换瞬间可能先看到新证书配旧私钥而重载失败；保持旧证书并在两个文件都写完后自动恢复，是预期行为。原子替换（`mv` 新文件到目标路径）可减少这一窗口。
- ACME 模式不使用该热更新路径，而由 ACME 续期逻辑更新动态 resolver；`masquerade.listenHTTPS` 共享 resolver，因此同样即时生效。

`check --server` 只校验当前文件，不启动热更新。

## 客户端 TLS 配置

```yaml
tls:
  sni: real.example.com        # 服务器名称；省略时取 server 主机名（Realms 下取 rendezvous 主机名）
  ca: server.crt               # 自定义 CA（PEM）；省略时使用 webpki 根证书
  pinSHA256: "ab12..."         # 可选：证书 DER 的 SHA-256 十六进制指纹（忽略 : - 空格）
  insecure: false              # true：跳过证书链与名称验证；已配置的 pinSHA256 仍会检查
  clientCertificate: client.crt # 可选：mTLS 客户端证书
  clientKey: client.key         # 必须与 clientCertificate 成对
  ech: AEX+...                  # 可选：ECHConfigList（见 ECH）
```

- 默认验证证书链与服务器名称（`sni`）；`tls.ca` 指定额外/替代根证书（指定后替代系统根证书）。
- `tls.insecure: true` 跳过链与名称验证，但 `pinSHA256` 仍会校验；`pinSHA256` 可单独使用或与 CA 校验叠加。
- `tls.ech` 与 `tls.insecure` 独立：ECH 为 fail-closed，`insecure` 不能绕过 ECH 拒绝。
- `clientCertificate` 与 `clientKey` 必须同时配置；用于 mTLS 服务端（`tls.clientCA`）。
- 分享 URI 包含 `sni`、`insecure`、`pinSHA256`、`ech`、`obfs` 等参数；`ca` 与私钥不会嵌入。URI 含认证口令，应视为敏感信息。

## 证书生成

```sh
./target/release/hysteria-r cert --host localhost
./target/release/hysteria-r cert --host "example.com,www.example.com" --cert server.crt --key server.key --valid-for 365d
./target/release/hysteria-r cert --host localhost --overwrite
```

- `--host`（别名 `--name`）支持逗号分隔的多个 DNS 名或 IP SAN；默认 host 为系统主机名（失败回退 `localhost`）。
- `--valid-for` 接受 humantime 时长（如 `365d`、`720h`），默认 `365d`；`--overwrite` 覆盖已有证书/私钥（默认拒绝覆盖）。
- 证书为 P-256 自签证书，私钥以 0600 写入（Unix），证书 0644；输出 `pinSHA256` 与示例 TLS 配置（示例固定打印 `sniGuard: disable` 与 `insecure: true` 的 MITM 警告，不随服务端默认值变化）：

  ```text
  Generated self-signed certificate:
    Certificate: server.crt
    Private key: server.key
    pinSHA256: <64 hex>

  Sample TLS config:

  # server.yaml
  tls:
    cert: server.crt
    key: server.key
    sniGuard: disable

  # client.yaml
  tls:
    insecure: true
    pinSHA256: <64 hex>

  WARNING: insecure: true is only MITM-resistant when paired with the shown pinSHA256.
  ```

  示例中的 `insecure: true` 仅用于快速本地验证；生产请改用 `ca` 或系统根证书并保留 `pinSHA256`（如需要）。
- `cert` 只生成普通自签证书，与 ECH 密钥无关；ECH 使用 `hysteria-r ech`（见 [ECH](ech.md)）。

## 测试与验证

```sh
# 证书加载/热更新/SNI Guard 单元测试
cargo test --release --locked --lib certloader -- --nocapture

# mTLS
cargo test --release --locked --test loopback mutual_tls -- --nocapture

# 官方 v2.14.2 对照：SNI Guard strict/default/disable 与证书热更新
HYSTERIA_OFFICIAL=/tmp/hysteria-official \
  cargo test --release --locked --test interop_v04 -- --ignored --nocapture --test-threads=1
```

- 库单元测试：`wildcard_and_ip_matching`、`guard_parsing_and_default`（空值 → `dns-san`）、`hot_reload_swaps_certificate`、`guarded_resolver_rejects_mismatched_sni`。
- `tests/loopback.rs`：`mutual_tls_requires_an_accepted_client_certificate` 验证 mTLS。
- `tests/interop_v04.rs`：`sni_guard_official_client`（官方客户端在 strict/default/disable 下的接受/拒绝与日志）、`sni_guard_official_server_rust_client`（官方服务端三种 guard 与 Rust 客户端）、`static_cert_hot_reload_official_client`（官方客户端观察证书轮换、旧证书失效、写入无效私钥时保留旧证书、恢复后重载成功）。
- 本机实测结果见[兼容性记录](../reference/compatibility.md)。

## 限制

- SNI Guard 只能检查 `ClientHello` 的 SNI，不能替代证书验证或认证；`disable` 时完全不做 SNI 检查。
- 无 SNI 连接在 `dns-san`/`strict` 下被拒绝（与上游“回退本机 IP”的行为不同，原因见上）；需要无 SNI 时用 `disable`。
- 热更新按 mtime 判断，依赖文件系统时间戳精度；替换证书/私钥时建议原子写入，且两个文件都写完后再依赖新证书。
- 静态证书热更新只在静态 `tls.cert`/`tls.key` 模式生效；ACME 使用续期机制，不读取静态文件。
- `masquerade.listenHTTPS` 仅 TLS 1.3 + HTTP/1.1，不启用 ECH；SNI Guard 对其生效。
- 不提供证书 OCSP stapling、CRL 或自动证书轮换（ACME 续期除外）。
