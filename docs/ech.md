# 客户端 ECH

ECH（Encrypted Client Hello）加密 TLS 握手中的 ClientHello，包括真实的 SNI。启用后，链路上的中间设备只能看到明文的外层「公开域名」（public name），真实服务器域名被封装在加密负载中。

Hysteria-R 支持**客户端** ECH：客户端可用 `tls.ech` 加密 ClientHello，并已与官方 Hysteria v2.14.1 的 ECH 服务端完成互通。**Rust 服务端不支持 ECH 终止**（服务端配置中出现 `ech` 字段会被拒绝，见下文），需要服务端 ECH 时请使用官方服务端或其它支持 ECH 的 Hysteria 服务端。

示例：[examples/ech-client.yaml](../examples/ech-client.yaml)。

## 生成 ECH 密钥与配置

Hysteria-R 没有 `ech` 生成子命令。请使用官方程序或 sing-box 生成：

```sh
# 官方 Hysteria（v2.12.3+）
hysteria ech --public-name decoy.example.com -o ech.pem
```

命令会：

- 写出包含私钥的 `ech.pem`（`ECH KEYS` 与 `ECH CONFIGS` 两个 PEM 块），**必须保密**；
- 在终端打印服务端配置（`ech.keyPath`）和客户端所需的 base64 配置列表（`tls.ech`）。

```sh
# 或使用 sing-box
sing-box generate ech-keypair decoy.example.com
```

`--public-name` 是明文传输的外层伪装 SNI，不是真实服务器域名；真实服务器域名仍由 `tls.sni` 指定并用于证书验证。生成的密钥不能替代 TLS 证书，请保留现有的证书和客户端验证设置。

## 客户端配置

```yaml
server: example.com:443
auth: "user:password"
tls:
  sni: real.example.com          # 真实服务器域名，用于证书验证
  ca: server.crt                 # 或使用系统根证书；测试环境可用自签 CA
  ech: AEX+DQBBKgAgACBr...AAA=   # 官方输出的 base64 ECHConfigList
```

`tls.ech` 支持三种取值（`check` 和启动时都会校验 ECHConfigList 结构）：

1. **内联 base64**：直接粘贴 `hysteria ech` 或官方服务端日志输出的 `configList`。
2. **base64 文件**：文件内容为 base64（可单行或折行），路径相对进程工作目录。
3. **PEM 文件**：如官方 `ech.pem`，自动读取其中的 `-----BEGIN ECH CONFIGS-----` 块（文件中同时含 `ECH KEYS` 块也可）。

客户端参数解析时优先尝试内联 base64；失败后才当作文件路径读取。无效值会报 `invalid configuration ...` 或 `file does not contain a valid ECH config list`。

分享 URI 也支持 `ech` 参数：`hysteria-r share` 会把 `tls.ech` 解析为原始 ECHConfigList 后以标准 base64 写入 URI（例如 `hysteria2://.../?sni=real.example.com&ech=...`）；从 URI 导入时同样会校验。URI 含认证口令和 ECH 配置，应视为敏感信息。

### 最小示例

```yaml
server: 127.0.0.1:18443
auth: "demo:local-demo-only"
tls:
  sni: inner.example.com
  ca: server.crt
  ech: AEX+DQBBKgAgACBrnuA4wR8MtBKPaPJ4vN3JH1bZed5mLp0qPl7l+hUrIwAEAAEAAQAScHVibGljLmV4YW1wbGUuY29tAAA=
```

（上面的 ECHConfigList 仅用于演示格式，对应私钥未包含在仓库中；请替换为自己的配置。）

## 与官方 ECH 服务端互通

官方服务端配置：

```yaml
listen: 127.0.0.1:18443
tls:
  cert: server.crt
  key: server.key
ech:
  keyPath: ech.pem
auth:
  type: password
  password: ech-demo-pass
speedTest: true
acl:
  inline:
    - direct(all)
```

证书 SAN 需同时包含真实域名（`tls.sni`）和公开域名（`--public-name`），例如用 `hysteria-r cert --host inner.example.com,public.example.com` 生成自签证书。随后用 Rust 客户端连接：

```sh
./target/release/hysteria-r check -c ech-client.yaml
./target/release/hysteria-r ping -c ech-client.yaml
./target/release/hysteria-r speedtest -c ech-client.yaml --data-size 65536
```

本次 v0.3.0 已验证：Rust 客户端 → 官方 v2.14.1 ECH 服务端，`ping`、`speedtest` 以及 TCP/UDP 转发均通过；官方服务端日志确认 ECH 启用；`tls.ech` 的内联 base64 与官方 `ech.pem` 文件路径两种形式均通过。负向验证：用无关的 ECH 配置列表连接时，Rust 客户端 `ping` 失败并报 rustls `ServerRejectedEncryptedClientHello`（错误信息中带有服务端返回的 retry config），没有回退到明文 SNI。若证书 SAN 未包含公开域名，拒绝过程可能表现为对端中止（`aborted by peer ... error 80`）或证书错误；测试时请确保证书同时覆盖真实域名与公开域名。

## 行为与限制

- **Fail-closed**：客户端配置了 ECH，但服务端拒绝（配置不匹配、密钥已轮换或服务端未启用 ECH）时，连接直接失败，不会回退到明文 SNI。`tls.insecure: true` 也不能绕过 ECH 拒绝（实测报 `ServerRejectedEncryptedClientHello`）；自签证书测试请提供正确的 `tls.ca` 或确保 ECH 被服务端接受。
- **密钥轮换**：服务端不再接受旧配置后，使用旧 `tls.ech` 的客户端会失败。当前 Rust 客户端基于 rustls 0.23 的 ECH 实现，**不会**自动使用服务端返回的 retry config 重试；需要把新配置重新分发给客户端（`hysteria-r share` 可生成新 URI）。官方服务端日志在密钥更新后会打印新的 `configList`。
- **服务端 ECH 未实现**：Rust 服务端配置 `ech:` / `ech.keyPath` 会报 `unsupported field ech`；服务端 TLS 不会解密 ECH。Rust 客户端只能与支持 ECH 终止的服务端（如官方 v2.14.1）配合使用 ECH。Rust 服务端仍可接受未启用 ECH 的客户端（明文 SNI）。
- **只保护 SNI**：ECH 保护的是 QUIC/TLS 握手中的 SNI；开启混淆（Salamander/Gecko）后整条连接已不是标准 QUIC，官方文档认为 ECH 不会带来额外收益。两者可同时配置，但本次未验证组合。
- **无生成子命令**：Hysteria-R 不提供 `ech` 生成命令，需使用官方程序或 sing-box；`hysteria-r cert` 只生成普通自签证书，与 ECH 无关。
- 与上游一样，公开域名只作为外层 SNI，不需要客户端解析；客户端仍通过 `server` 连接服务端，并用真实 `tls.sni` 验证证书。网络需允许 QUIC/UDP 到服务端。

## 排障

| 现象 | 可能原因 |
| --- | --- |
| `invalid configuration ... ECH config is neither valid base64 nor a readable file` | `tls.ech` 既不是合法 base64，也不是可读文件；检查是否粘贴了完整配置列表、路径是否正确 |
| `file does not contain a valid ECH config list` | 文件内容不是完整 ECHConfigList，或 PEM 块标签不是 `ECH CONFIGS` |
| `ServerRejectedEncryptedClientHello`（或 `aborted by peer ... error 80`） | 服务端未启用 ECH、使用了不同密钥，或客户端配置已过期；重新获取 `configList`。同时确认证书 SAN 覆盖公开域名与真实域名 |
| 连接超时/握手失败 | 确认 `tls.sni` 与证书匹配、证书 SAN 含公开域名与真实域名、两端版本支持 ECH |

更多兼容性信息见[兼容性记录](compatibility.md)。
