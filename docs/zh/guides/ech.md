# ECH（Encrypted Client Hello）

ECH 加密 TLS 握手中的 ClientHello，包括真实 SNI。启用后，链路上的中间设备只能看到明文的外层「公开域名」（public name），真实服务器域名被封装在加密负载中。Hysteria 的 TLS 在 QUIC 上运行（TLS 1.3），因此 ECH 作用于 QUIC 握手。

v0.4.0 起 Hysteria-R **客户端与服务端均支持 ECH**：服务端用 `ech.keyPath` 加载 ECH 密钥并终止 ECH；客户端用 `tls.ech` 发送 ECH，并支持服务端返回的 retry configs（密钥轮换）自动重试一次。实现与官方 Hysteria v2.14.2 及 `sing-box` 的 ECH 密钥格式兼容。

示例：[examples/ech-client.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/ech-client.yaml)（客户端）、[examples/ech-server.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/ech-server.yaml)（服务端）。

## 生成 ECH 密钥

Hysteria-R 提供 `ech` 子命令（与官方 `hysteria ech` 兼容）：

```sh
./target/release/hysteria-r ech --public-name public.example.com -o ech.pem
```

选项：

| 选项 | 默认 | 说明 |
| --- | --- | --- |
| `--public-name <NAME>` | 必填 | 明文外层 SNI（可见域名）；不是真实服务器域名 |
| `--config-id <N>` | `-1`（随机） | ECH config ID：0–255，或 `-1` 随机 |
| `--max-name-length <N>` | `0` | 内层服务器名长度提示（0–255；0 表示未知） |
| `--aead <LIST>` | `aes-128-gcm` | HPKE AEAD：`aes-128-gcm`、`aes-256-gcm`、`chacha20-poly1305`；可重复（`--aead aes-128-gcm --aead chacha20-poly1305`）或逗号分隔；单个 `--aead` 会替换默认值；写入同一个 ECHConfig 的套件列表 |
| `-o, --output <PATH>` | `ech.pem` | 输出密钥文件（包含私钥；Unix 权限 0600） |
| `--overwrite` | 关 | 覆盖已存在的输出文件；默认拒绝覆盖 |

命令输出示例：

```text
Generated ECH key file: ech.pem
Keep this file private; share only the client config below.

# server.yaml
ech:
  keyPath: "ech.pem"

# client.yaml (keep your existing TLS certificate verification settings)
tls:
  ech: AEX+DQBBXgAgACB3HLRsCTIMWUD2WHvl05s30UP76h0a/6jBPsIjiVkVOwAEAAEAAQAScHVibGljLmV4YW1wbGUuY29tAAA=
```

输出文件包含两个 PEM 块（与官方 `hysteria ech`、`sing-box generate ech-keypair` 相同）：

- `-----BEGIN ECH KEYS-----`：私钥材料。每个条目为 `u16 len | X25519 私钥` 后接 `u16 len | ECHConfig`；一个文件可包含多个条目（多密钥/轮换）。**必须保密**。
- `-----BEGIN ECH CONFIGS-----`：公开的 ECHConfigList（`u16 总长` + 各 ECHConfig）。客户端只需这个块（`tls.ech` 或 base64）。

也可以使用官方程序生成，Hysteria-R 服务端/客户端可直接读取：

```sh
hysteria ech --public-name decoy.example.com -o ech.pem
sing-box generate ech-keypair decoy.example.com
```

`--public-name` 是明文传输的外层伪装 SNI；真实服务器域名仍由客户端 `tls.sni` 指定并用于证书验证。ECH 密钥不能替代 TLS 证书：服务端证书 SAN 必须同时覆盖真实域名（`tls.sni`）和公开域名（`--public-name`），否则 ECH 拒绝/重试握手时无法用公开域名验证证书。

## 服务端配置

```yaml
listen: :443
tls:
  cert: server.crt            # SAN 需包含真实域名与公开域名
  key: server.key
  sniGuard: dns-san           # 默认；需证书 DNS SAN 覆盖客户端 SNI
ech:
  keyPath: ech.pem            # 由 `hysteria-r ech` 或官方 `hysteria ech` 生成
auth:
  type: password
  password: "replace-with-a-strong-password"
acl:
  inline:
    - direct(all)
```

- 服务端启动时读取 `ech.keyPath`（`ECH KEYS` 块），把其中**所有**密钥作为可接受密钥，并全部作为 retry config 发送；启动日志会打印客户端可用的 config list：

  ```text
  2027-01-01T04:35:10+01:00	INFO	ECH enabled, set the following config list on clients (tls.ech)	{"configList": "AEX+..."}
  ```

- `check --server` 会加载并校验 ECH 密钥文件（PEM、条目、X25519 公钥/私钥匹配、ECHConfig 结构），不绑定端口。
- 服务端 ECH 终止由 vendored rustls 补丁实现：解密 ClientHelloInner、重建内层握手（含 outer_extensions 压缩/填充）、在 ServerHello.random 末尾写入接受确认、拒绝时在 EncryptedExtensions 中返回 retry configs；TLS 1.3 over QUIC 已验证。
- **密钥轮换**：ECH 密钥在服务端启动时加载，运行中不会热重载。轮换步骤：
  1. 生成新密钥文件（新 `ech.pem`）；
  2. 将旧密钥条目与新密钥条目合并到同一个 `ECH KEYS` 文件（`hysteria-r ech` 生成的 PEM 可拼接；`ech::encode_keys_pem` 亦提供库 API），重启服务端；
  3. 服务端同时接受旧/新密钥，并在拒绝时把两者都作为 retry configs 下发；旧客户端首次连接被拒绝后，Rust 客户端会用 retry configs 自动重试一次并成功（官方客户端不会自动重试，需要更新 `tls.ech`）；
  4. 客户端更新到新配置后，可从文件中移除旧密钥并再次重启。
- **ACME + ECH**：服务端可同时配置 `acme` 与 `ech`（`acme` 与静态 `tls.cert`/`tls.key` 仍互斥）；`check --server` 验证两者可共存。ACME 续期通过动态 resolver 生效，ECH 密钥在启动时加载；`tests/interop_v04.rs::acme_ech_official_client` 使用 Pebble HTTP-01 签发 + 服务端 ECH，验证官方 ECH 客户端与 Rust ECH 客户端均可连接（Pebble 不可用时自动 SKIP）。
- **ChromeParrot + ECH**：默认 ChromeParrot 客户端发送真实 ECH 时保持 Chrome ClientHello 结构；与官方服务端/客户端均已验证。

## 客户端配置

```yaml
server: example.com:443
auth: "user:password"
tls:
  sni: real.example.com          # 真实服务器域名，用于证书验证
  ca: server.crt                 # 或系统根证书；自签测试用对应 CA
  ech: AEX+DQBBXgAgACB...AAA=    # 内联 base64、base64 文件路径，或 ech.pem（读取 ECH CONFIGS）
```

`tls.ech` 支持三种取值（`check` 与启动时校验 ECHConfigList 结构）：

1. **内联 base64**：`hysteria-r ech` 或官方服务端日志输出的 config list。
2. **base64 文件**：内容为 base64（单行或折行），路径相对进程工作目录。
3. **PEM 文件**：如 `ech.pem`，自动读取 `-----BEGIN ECH CONFIGS-----` 块（文件同时含 `ECH KEYS` 块也可以，但客户端只使用公钥配置）。

解析时优先尝试内联 base64，失败后当作文件路径读取；无效值报 `ECH config is neither valid base64 nor a readable file` 或 `file does not contain a valid ECH config list`。分享 URI 支持 `ech=`：`hysteria-r share` 会把 `tls.ech` 解析为原始 ECHConfigList 后以标准 base64 写入 URI；URI 含认证口令与 ECH 配置，应视为敏感信息。

### 客户端重试（retry configs）

- 服务端拒绝 ECH（配置不匹配或密钥已轮换）时，会在握手中返回 retry configs。Rust 客户端检测到 `server rejected ECH (retry configs: ...)` 后，会用服务端提供的 ECHConfigList 重建客户端配置并**自动重试一次**；重试成功后，该配置会保留在此 `Client` 实例中供后续连接使用。
- 只重试一次：若服务端返回的 retry configs 仍不可用（或再次被拒绝），连接失败并报 `ECH retry with the server-provided config failed`；不会无限重试，也不会回退到明文 SNI。
- 官方 Hysteria 客户端（Go）不会自动重试，遇到密钥轮换需要手动更新 `tls.ech`；Rust 客户端对官方 ECH 服务端同样支持自动重试（`tests/interop_ech.rs`）。
- 若服务端未启用 ECH（不返回 retry configs），Rust 客户端直接 fail-closed，不会回退明文 SNI；`tls.insecure: true` 也不能绕过 ECH 拒绝。

## 行为与限制

- **Fail-closed**：配置了 ECH 但服务端拒绝/未启用/密钥不匹配时，连接直接失败，不回退明文 SNI；`tls.insecure` 不能绕过。
- **只保护 SNI**：ECH 保护 QUIC/TLS 握手中的 SNI；开启 Salamander/Gecko 后整条连接已不是标准 QUIC，官方文档认为 ECH 收益有限。两者可同时配置（Gecko+ECH 组合未单独验证）。
- **ECH 仅在 QUIC 端点终止**：Hysteria 的 TLS 在 QUIC 上；`masquerade.listenHTTPS` 的普通 TLS 监听不启用 ECH。Hysteria 没有 TLS/TCP 客户端传输。
- **HRR**：rustls 补丁包含 HelloRetryRequest 的 ECH 确认路径，但自动化测试未覆盖 HRR 场景（ChromeParrot/常规 QUIC 握手使用 X25519MLKEM768 + X25519，通常不触发 HRR）。
- **密钥文件**：服务端不热重载 `ech.keyPath`，轮换需重启；客户端 `tls.ech` 变化需重新加载配置。私钥文件权限 0600，不要提交到仓库。
- **公开域名与证书**：证书 SAN 需同时覆盖真实域名与公开域名；自签测试请用 `hysteria-r cert --host inner.example.com,public.example.com`。
- **`ech` 子命令**：只生成 X25519/HKDF-SHA256 的 ECHConfig（与官方默认一致）；不支持自定义 KEM 或扩展。

## 与官方 v2.14.2 互通

测试覆盖：

```sh
# Rust 客户端 ↔ Rust 服务端 ECH、官方客户端 → Rust 服务端、密钥兼容、轮换/重试/负向
cargo test --release --locked --test ech -- --nocapture

# Rust 客户端 → 官方 ECH 服务端（官方客户端/服务端密钥轮换与 retry）
HYSTERIA_OFFICIAL=/tmp/hysteria-official \
  cargo test --release --locked --test interop_ech -- --nocapture
```

本机实测（`HYSTERIA_OFFICIAL=/tmp/hysteria-official`）：

- `tests/ech.rs` **11 passed**：`generate_load_and_validate_keys`、`acme_and_ech_validate_together`、`key_rotation_pem_roundtrip`、`rust_client_ech_tcp_udp_speedtest`、`rust_client_ech_with_chrome_parrot_disabled`、`rust_client_ech_retries_after_key_rotation`、`rust_client_ech_fails_closed_without_server_keys`、`rust_client_wrong_key_with_cert_lacking_public_name_fails_closed`、`rust_client_ech_all_aead_suites_and_pem_input`、`rust_client_retry_is_attempted_only_once`、`official_client_ech_to_rust_server_and_ech_key_compat`。
- `tests/interop_ech.rs` **4 passed**：`rust_client_ech_to_official_server`、`rust_client_ech_retry_against_official_server`、`rust_client_ech_fails_closed_without_official_ech_keys`、`official_server_key_rotation_with_rust_client`。
- `tests/interop_v04.rs::acme_ech_official_client`（ignored，需官方二进制 + Pebble）**通过**：ACME HTTP-01 证书 + 服务端 ECH + 官方 ECH 客户端 + Rust ECH 客户端。
- 官方客户端 ECH ping → Rust 服务端通过（默认 ChromeParrot 与 `disableChromeParrot: true` 两种）；官方 `hysteria ech` 生成的密钥文件可被 Rust 服务端加载，且其打印的 config list 与 Rust 推导结果一致；官方客户端使用不匹配 ECH 配置时 fail-closed；官方服务端密钥轮换时 Rust 客户端通过 retry configs 成功连接。
- 已覆盖：官方客户端 ECH → Rust 服务端、官方 `hysteria ech` 密钥兼容、ACME+ECH（Pebble）、ECH+ChromeParrot 双向、透明代理 + 官方 ECH 服务端（`interop_netops`）。
- 未验证：HRR 场景、ECH + Gecko 组合、ECH + Realms、ECH + Mimic、ECH + TUN、官方客户端 ECH 经端口跳跃。

## 排障

| 现象 | 可能原因 |
| --- | --- |
| `invalid configuration ... ECH config is neither valid base64 nor a readable file` | `tls.ech` 既不是合法 base64，也不是可读文件；检查是否粘贴了完整 config list、路径是否正确 |
| `file does not contain a valid ECH config list` | 文件不是完整 ECHConfigList，或 PEM 块标签不是 `ECH CONFIGS` |
| `server rejected ECH`（或 `aborted by peer ... error 80`） | 服务端未启用 ECH、使用了不同密钥，或客户端配置已过期；Rust 客户端会尝试 retry configs 一次；仍失败请更新 `tls.ech` 并确认证书 SAN 覆盖公开域名与真实域名 |
| 服务端日志 `sni guard rejected connection` | 默认 `tls.sniGuard: dns-san` 要求证书 DNS SAN 覆盖客户端 `tls.sni`；检查证书 SAN 或按需设置 `sniGuard: disable`（见 [TLS](tls.md)） |
| 连接超时/握手失败 | 确认 `tls.sni` 与证书匹配、证书 SAN 含公开域名与真实域名、两端均支持 ECH；确认服务端 `ech.keyPath` 可读 |

更多兼容性信息见[兼容性记录](../reference/compatibility.md)。
